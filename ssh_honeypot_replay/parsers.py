"""Turn auth.log lines and Cowrie JSON lines into one list of events.

Nothing here decides whether an event is suspicious. See analysis.py for that.
"""

from __future__ import annotations

import gzip
import ipaddress
import json
import re
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Event kinds
FAILED = "failed"
INVALID_USER = "invalid_user"
ACCEPTED = "accepted"

# Log formats
AUTH = "auth"
COWRIE = "cowrie"

MONTHS = {
    name: number
    for number, name in enumerate(
        "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1
    )
}

# OpenSSH 9.8 moved these messages from sshd to sshd-session.
_SYSLOG = re.compile(
    r"^(?:(?P<iso>\d{4}-\d\d-\d\dT\S+)"
    r"|(?P<month>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<clock>\d\d:\d\d:\d\d))"
    r" \S+ sshd(?:-session|-auth)?(?:\[\d+\])?: (?P<message>.*)$"
)
_REPEATED = re.compile(r"^message repeated (?P<count>\d{1,5}) times: \[ (?P<message>.*)\]$")

# The client chooses the username, so it can contain text such as
# "x from 192.0.2.1 port 22 ssh2". The greedy ".*" makes the last address on the
# line win, and that is the one sshd wrote.
_ATTEMPT = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>password|publickey|keyboard-interactive(?:/\S+)?)"
    r" for (?P<invalid>invalid user )?(?P<user>.*)"
    r" from (?P<source>\S+) port \d+(?: ssh2(?:: .*)?)?$"
)
_INVALID_USER = re.compile(
    r"^Invalid user (?P<user>.*) from (?P<source>\S+?)(?: port \d+)?$"
)
_COUNTED_FAILURES = ("password", "keyboard-interactive")


class LogError(Exception):
    """The input is empty or could not be read."""


@dataclass(frozen=True)
class Event:
    time: datetime
    kind: str
    source: str
    username: str
    origin: str
    method: str = ""
    # True when sshd said the account doesn't exist.
    unknown_user: bool = False
    # Kept in memory to count distinct values. Never written to a report.
    password: str | None = field(default=None, repr=False)


@dataclass
class ParsedLog:
    name: str
    format: str
    lines: int = 0
    malformed: int = 0
    assumed_utc: bool = False
    events: list[Event] = field(default_factory=list)


def normalise_address(text: str) -> str | None:
    """Return a canonical IP address, or None if the text isn't one."""
    # ipaddress accepts any characters in an IPv6 zone, including shell syntax.
    if "%" in text:
        return None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address)


def _clean(value: object) -> str:
    """Make a logged value safe to encode, since JSON can hold lone surrogates."""
    return str(value).encode("utf-8", "replace").decode("utf-8")


def _source(text: str) -> str:
    return normalise_address(text) or _clean(text)


def _parse_iso(text: str) -> tuple[datetime, bool]:
    """Return a UTC time, and whether the zone was missing and had to be assumed."""
    # Python 3.10 rejects "Z", "+0000" and fractions that aren't 3 or 6 digits.
    text = re.sub(r"Z$", "+00:00", text)
    text = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", text)
    text = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), text)
    moment = datetime.fromisoformat(text)
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc), True
    return moment.astimezone(timezone.utc), False


def _parse_message(message: str) -> tuple[int, dict] | None:
    """Read the part after "sshd[123]: ". Returns a repeat count and event fields."""
    count = 1
    repeated = _REPEATED.match(message)
    if repeated:
        count = int(repeated["count"])
        message = repeated["message"].rstrip()

    match = _ATTEMPT.match(message)
    if match:
        method = match["method"]
        accepted = match["result"] == "Accepted"
        if not accepted and not method.startswith(_COUNTED_FAILURES):
            return None
        return count, {
            "kind": ACCEPTED if accepted else FAILED,
            "source": _source(match["source"]),
            "username": _clean(match["user"]),
            "method": method,
            "unknown_user": match["invalid"] is not None,
        }

    match = _INVALID_USER.match(message)
    if match:
        return count, {
            "kind": INVALID_USER,
            "source": _source(match["source"]),
            "username": _clean(match["user"]),
            "unknown_user": True,
        }
    return None


def parse_auth_lines(
    lines, name: str = "auth.log", year: int | None = None, now: datetime | None = None
) -> ParsedLog:
    """Parse syslog text. ``year`` is the year of the newest line."""
    log = ParsedLog(name=name, format=AUTH)
    # Traditional timestamps have no year, so remember how many times the month
    # wrapped round and work out real dates once the last line has been seen.
    pending: list[tuple[int, datetime | tuple[int, int, str], dict]] = []
    wraps = 0
    last_month = 0

    for line in lines:
        log.lines += 1
        match = _SYSLOG.match(line.rstrip("\r\n"))
        if not match:
            continue
        if match["month"]:
            month = MONTHS.get(match["month"])
            if month is None:
                log.malformed += 1
                continue
            if last_month - month >= 6:
                wraps += 1
            last_month = month
            stamp: datetime | tuple[int, int, str] = (month, int(match["day"]), match["clock"])
        else:
            try:
                stamp, assumed = _parse_iso(match["iso"])
            except (ValueError, OverflowError):
                log.malformed += 1
                continue
            log.assumed_utc |= assumed
        parsed = _parse_message(match["message"])
        if parsed is None:
            continue
        count, fields = parsed
        pending.extend([(wraps, stamp, fields)] * count)

    now = now or datetime.now(timezone.utc)
    newest_year = year or now.year

    def resolve(wrap: int, stamp: tuple[int, int, str], final_year: int) -> datetime:
        month, day, clock = stamp
        hour, minute, second = (int(part) for part in clock.split(":"))
        return datetime(
            final_year - (wraps - wrap), month, day, hour, minute, second, tzinfo=timezone.utc
        )

    if year is None:
        # A December log read in January would otherwise land in the future.
        undated = [(wrap, stamp) for wrap, stamp, _ in pending if isinstance(stamp, tuple)]
        if undated:
            try:
                if resolve(*undated[-1], newest_year) > now + timedelta(days=1):
                    newest_year -= 1
            except ValueError:
                pass

    for wrap, stamp, fields in pending:
        if isinstance(stamp, tuple):
            try:
                stamp = resolve(wrap, stamp, newest_year)
            except ValueError:
                log.malformed += 1
                continue
            log.assumed_utc = True
        log.events.append(Event(time=stamp, origin=AUTH, **fields))
    return log


def parse_cowrie_lines(lines, name: str = "cowrie.json") -> ParsedLog:
    """Parse Cowrie JSON lines, keeping only the two login events."""
    log = ParsedLog(name=name, format=COWRIE)
    kinds = {"cowrie.login.failed": FAILED, "cowrie.login.success": ACCEPTED}
    for line in lines:
        log.lines += 1
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            log.malformed += 1
            continue
        if not isinstance(record, dict):
            log.malformed += 1
            continue
        event_id = record.get("eventid")
        kind = kinds.get(event_id) if isinstance(event_id, str) else None
        if kind is None:
            continue
        try:
            moment, assumed = _parse_iso(str(record["timestamp"]))
            source = _source(str(record["src_ip"]))
            username = _clean(record["username"])
        except (KeyError, ValueError, OverflowError):
            log.malformed += 1
            continue
        log.assumed_utc |= assumed
        password = record.get("password")
        log.events.append(
            Event(
                time=moment,
                kind=kind,
                source=source,
                username=username,
                origin=COWRIE,
                method="publickey" if password is None else "password",
                password=None if password is None else str(password),
            )
        )
    return log


def _open_text(path: Path):
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8-sig", errors="replace", newline="\n")
    return open(path, encoding="utf-8-sig", errors="replace", newline="\n")


def detect_format(path: Path) -> str:
    """Cowrie lines are JSON objects. Anything else is treated as syslog text."""
    with _open_text(path) as handle:
        for line in handle:
            if line.strip():
                return COWRIE if line.lstrip().startswith("{") else AUTH
    raise LogError(f"{path.name} is empty")


def parse_file(path: Path, log_format: str = "auto", year: int | None = None) -> ParsedLog:
    """Read one file. Raises LogError if it is empty or can't be read."""
    try:
        if log_format == "auto":
            log_format = detect_format(path)
        with _open_text(path) as handle:
            if log_format == COWRIE:
                log = parse_cowrie_lines(handle, path.name)
            else:
                log = parse_auth_lines(handle, path.name, year)
    except (OSError, EOFError, zlib.error) as error:
        reason = getattr(error, "strerror", None) or str(error)
        raise LogError(f"cannot read {path}: {reason}") from error
    return log
