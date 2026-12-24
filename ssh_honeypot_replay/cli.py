"""Command line: read logs, analyse them, write the report."""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import sys
from dataclasses import fields
from pathlib import Path

from . import __version__
from .analysis import Limits, analyse
from .parsers import AUTH, COWRIE, LogError, parse_file
from .report import build_result, render_markdown, valid_jail_name


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        value = 0
    if value < 1:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number above 0")
    return value


def _window(text: str) -> int:
    value = _positive_int(text)
    if value > 86400:
        raise argparse.ArgumentTypeError("the window can't be longer than 86400 seconds")
    return value


def _ratio(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        value = math.nan
    if not math.isfinite(value) or value < 1:
        raise argparse.ArgumentTypeError(f"{text!r} is not a number of 1 or more")
    return value


def _share(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        value = math.nan
    if not 0 < value <= 1:
        raise argparse.ArgumentTypeError(f"{text!r} is not between 0 and 1")
    return value


def _year(text: str) -> int:
    value = _positive_int(text)
    if not 1970 <= value <= 9998:
        raise argparse.ArgumentTypeError(f"{text!r} is not a usable year")
    return value


def _port(text: str) -> int:
    value = _positive_int(text)
    if value > 65535:
        raise argparse.ArgumentTypeError(f"{text!r} is not a TCP port")
    return value


def _network(text: str):
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"{text!r} is not an address or CIDR range") from error


def _jail(text: str) -> str:
    if not valid_jail_name(text):
        raise argparse.ArgumentTypeError(f"{text!r} is not a usable jail name")
    return text


# Option names match the fields of Limits.
THRESHOLDS = [
    ("burst_attempts", _positive_int, "attempts from one address that make a burst"),
    ("burst_window", _window, "length of the burst window in seconds"),
    ("pattern_min", _positive_int, "attempts needed before a source gets a pattern label"),
    ("stuffing_users", _positive_int, "distinct usernames needed for the stuffing label"),
    ("stuffing_ratio", _ratio, "most attempts per username for the stuffing label"),
    ("targeted_share", _share, "share of attempts on one username for the targeted label"),
    ("distributed_sources", _positive_int, "addresses trying one username before it is listed"),
    ("suspect_failures", _positive_int, "failures before an accepted login is flagged"),
    ("block_min", _positive_int, "attempts that make an address a block candidate"),
]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssh-honeypot-replay",
        description="Summarise SSH brute-force activity in saved auth.log and Cowrie JSON logs. "
        "Reads files only. Block rules are printed as text and never run.",
    )
    parser.add_argument("logs", nargs="+", type=Path, help="log files, plain or .gz")
    parser.add_argument(
        "--format", choices=("auto", AUTH, COWRIE), default="auto", help="default: auto, per file"
    )
    parser.add_argument(
        "--year", type=_year, help="year of the newest line, for timestamps that have no year"
    )
    parser.add_argument("--out", type=Path, metavar="FILE", help="write the Markdown report here")
    parser.add_argument("--json", type=Path, metavar="FILE", help="also write the results as JSON")
    parser.add_argument("--top", type=_positive_int, default=10, help="rows per ranked table")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    rules = parser.add_argument_group("block suggestions")
    rules.add_argument(
        "--allow",
        type=_network,
        action="append",
        default=[],
        metavar="CIDR",
        help="never suggest blocking this address or range (repeatable)",
    )
    rules.add_argument("--ssh-port", type=_port, default=22, help="port used in the rules")
    rules.add_argument("--jail", type=_jail, default="sshd", help="fail2ban jail name")

    group = parser.add_argument_group("thresholds")
    defaults = {f.name: f.default for f in fields(Limits)}
    for name, kind, text in THRESHOLDS:
        group.add_argument(
            "--" + name.replace("_", "-"),
            type=kind,
            default=defaults[name],
            help=f"{text} (default: %(default)s)",
        )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    inputs = [path.resolve() for path in args.logs]
    if len(set(inputs)) != len(inputs):
        parser.error("the same log was given twice, which would double its counts")
    outputs = [path.resolve() for path in (args.out, args.json) if path]
    if set(outputs) & set(inputs):
        parser.error("an output file can't be one of the input logs")
    if len(set(outputs)) != len(outputs):
        parser.error("--out and --json can't be the same file")

    limits = Limits(**{name: getattr(args, name) for name, _, _ in THRESHOLDS})
    try:
        logs = [parse_file(path, args.format, args.year) for path in args.logs]
        events = [event for log in logs for event in log.events]
        result = build_result(
            logs, analyse(events, limits, args.allow), limits, args.top, args.ssh_port, args.jail
        )
        markdown = render_markdown(result)
        if args.json:
            args.json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
        if args.out:
            args.out.write_text(markdown, encoding="utf-8", newline="\n")
        else:
            # A Windows console may not have every character a username can hold.
            if hasattr(sys.stdout, "reconfigure"):
                sys.stdout.reconfigure(errors="backslashreplace")
            print(markdown, end="")
    except LogError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"error: cannot write output: {error}", file=sys.stderr)
        return 2
    return 0
