"""Build the JSON structure, the Markdown report and the dry-run block rules.

The rules are text. This package never imports subprocess and never runs them.
"""

from __future__ import annotations

import re
from dataclasses import asdict
from datetime import datetime

from . import __version__
from .analysis import Analysis, BlockCandidate, Limits
from .parsers import ParsedLog, normalise_address

BAR_WIDTH = 30
MAX_TEXT = 80


def _time(moment: datetime | None) -> str | None:
    return moment.strftime("%Y-%m-%d %H:%M:%S") if moment else None


def code(value: object) -> str:
    """Show logged text in a table cell without letting it break out of the cell.

    Usernames come from the attacker, so backticks, pipes, control characters and
    direction overrides are replaced before anything is printed.
    """
    text = "".join(c if c.isprintable() else "\ufffd" for c in str(value))
    text = text.replace("`", "'").replace("|", "\u00a6")
    if len(text) > MAX_TEXT:
        text = text[: MAX_TEXT - 3] + "..."
    return f"`{text}`" if text.strip() else "(blank)"


def _table(headers: list[str], rows: list[list[object]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return lines


def ufw_rules(block: list[BlockCandidate], port: int) -> list[str]:
    """ufw commands, commented out. "prepend" puts a deny ahead of existing allows."""
    return [
        f"# sudo ufw prepend deny proto tcp from {candidate.source} to any port {port}"
        for candidate in block
        if normalise_address(candidate.source)
    ]


def fail2ban_rules(block: list[BlockCandidate], jail: str) -> list[str]:
    """fail2ban-client commands, commented out."""
    return [
        f"# sudo fail2ban-client set {jail} banip {candidate.source}"
        for candidate in block
        if normalise_address(candidate.source)
    ]


def fail2ban_jail(limits: Limits, jail: str, port: int) -> list[str]:
    """A jail that would trip at the burst threshold used for this report."""
    return [
        f"# [{jail}]",
        "# enabled = true",
        f"# port = {port}",
        f"# maxretry = {limits.burst_attempts}",
        f"# findtime = {limits.burst_window}",
        "# bantime = 3600",
    ]


def build_result(
    logs: list[ParsedLog],
    analysis: Analysis,
    limits: Limits,
    top: int = 10,
    ssh_port: int = 22,
    jail: str = "sshd",
) -> dict:
    """One plain dictionary that both outputs are made from."""
    return {
        "tool": {"name": "ssh-honeypot-replay", "version": __version__},
        "inputs": [
            {
                "name": log.name,
                "format": log.format,
                "lines": log.lines,
                "events": len(log.events),
                "malformed": log.malformed,
                "assumed_utc": log.assumed_utc,
            }
            for log in logs
        ],
        "thresholds": asdict(limits),
        "totals": {
            "first_event": _time(analysis.first),
            "last_event": _time(analysis.last),
            "attempts": analysis.attempts,
            "failed_logins": analysis.failed,
            "invalid_user_only": analysis.probes,
            "honeypot_logins": analysis.decoy_logins,
            "server_logins": analysis.server_logins,
            "sources": len(analysis.sources),
            "usernames": len(analysis.usernames),
        },
        "suspect_logins": [
            {**asdict(login), "time": _time(login.time)} for login in analysis.suspect_logins
        ],
        "bursts": [
            {**asdict(burst), "start": _time(burst.start), "end": _time(burst.end)}
            for burst in analysis.bursts
        ],
        "top_sources": [
            {**asdict(source), "first": _time(source.first), "last": _time(source.last)}
            for source in analysis.sources[:top]
        ],
        "top_usernames": [
            {"username": name, "attempts": count, "sources": sources}
            for name, count, sources in analysis.usernames[:top]
        ],
        "invalid_usernames": {
            "total": len(analysis.invalid_usernames),
            "top": [
                {"username": name, "attempts": count}
                for name, count in analysis.invalid_usernames[:top]
            ],
        },
        "distributed_usernames": [
            {"username": name, "attempts": count, "sources": sources}
            for name, count, sources in analysis.distributed
        ],
        "server_logins": [
            {"source": source, "username": name, "method": method, "count": count}
            for source, name, method, count in analysis.logins
        ],
        "attempts_by_hour_utc": analysis.hours,
        "blocklist": {
            "candidates": [asdict(candidate) for candidate in analysis.block],
            "held_back": [asdict(candidate) for candidate in analysis.held_back],
            "dry_run": {
                "ufw": ufw_rules(analysis.block, ssh_port),
                "fail2ban": fail2ban_rules(analysis.block, jail),
                "fail2ban_jail": fail2ban_jail(limits, jail, ssh_port),
            },
        },
    }


def render_markdown(result: dict) -> str:
    totals = result["totals"]
    limits = result["thresholds"]
    lines = ["# SSH log report", ""]
    lines += _table(
        ["Input", "Format", "Lines", "Login events", "Malformed"],
        [
            [code(i["name"]), i["format"], i["lines"], i["events"], i["malformed"]]
            for i in result["inputs"]
        ],
    )
    lines.append("")

    if not totals["first_event"]:
        lines += ["No SSH login events were found, so there is nothing to summarise.", ""]
        return "\n".join(lines)

    lines += [f"Events run from {totals['first_event']} to {totals['last_event']} UTC.", ""]
    if any(i["assumed_utc"] for i in result["inputs"]):
        lines += [
            "At least one input had timestamps with no time zone. Those were read as UTC, "
            "so the hours are the server's local time if its clock was set to something else.",
            "",
        ]
    lines += _table(
        ["Count", "Total"],
        [
            ["Login attempts", totals["attempts"]],
            ["Failed logins", totals["failed_logins"]],
            ["Invalid user lines with no matching failure", totals["invalid_user_only"]],
            ["Logins the honeypot let in", totals["honeypot_logins"]],
            ["Accepted logins in auth logs (not counted as attempts)", totals["server_logins"]],
            ["Distinct sources", totals["sources"]],
            ["Distinct usernames", totals["usernames"]],
        ],
    )

    lines += ["", "## Accepted logins after failures", ""]
    if result["suspect_logins"]:
        lines += [
            "Check these first. Each one is a real login from an address that had already failed "
            f"at least {limits['suspect_failures']} times.",
            "",
        ]
        lines += _table(
            ["Time (UTC)", "Source", "Username", "Method", "Earlier failures"],
            [
                [s["time"], code(s["source"]), code(s["username"]), s["method"], s["earlier_failures"]]
                for s in result["suspect_logins"]
            ],
        )
    else:
        lines.append(
            f"None. No accepted login followed {limits['suspect_failures']} or more failures "
            "from the same address."
        )

    lines += ["", "## Brute-force bursts", ""]
    if result["bursts"]:
        lines += [
            f"A burst is {limits['burst_attempts']} or more attempts from one address within "
            f"{limits['burst_window']} seconds. Overlapping windows are joined.",
            "",
        ]
        lines += _table(
            ["Source", "Start (UTC)", "End (UTC)", "Attempts", "Busiest window"],
            [
                [code(b["source"]), b["start"], b["end"], b["attempts"], b["peak"]]
                for b in result["bursts"]
            ],
        )
    else:
        lines.append(
            f"None. No address made {limits['burst_attempts']} attempts within "
            f"{limits['burst_window']} seconds."
        )

    lines += ["", "## Top sources", ""]
    lines += _table(
        ["Source", "Attempts", "Usernames", "Most tried", "Distinct passwords", "Pattern"],
        [
            [
                code(s["source"]),
                s["attempts"],
                s["usernames"],
                f"{code(s['top_username'])} ({s['top_username_attempts']})",
                "not logged" if s["passwords"] is None else s["passwords"],
                s["pattern"],
            ]
            for s in result["top_sources"]
        ],
    )
    lines += [
        "",
        "The pattern is a heuristic. Many names tried a few times each is labelled as stuffing or "
        "spraying, and one name taking most of the attempts is labelled as targeted.",
        "",
        "## Top usernames",
        "",
    ]
    lines += _table(
        ["Username", "Attempts", "Sources"],
        [[code(u["username"]), u["attempts"], u["sources"]] for u in result["top_usernames"]],
    )

    if result["distributed_usernames"]:
        lines += [
            "",
            f"Tried from {limits['distributed_sources']} or more addresses: "
            + ", ".join(
                f"{code(u['username'])} ({u['sources']} sources)"
                for u in result["distributed_usernames"]
            )
            + ".",
        ]

    invalid = result["invalid_usernames"]
    lines += ["", "## Usernames that don't exist on the server", ""]
    if invalid["total"]:
        lines += [
            f"sshd rejected {invalid['total']} distinct names as invalid. "
            f"The table shows up to {len(invalid['top'])}.",
            "",
        ]
        lines += _table(
            ["Username", "Attempts"], [[code(u["username"]), u["attempts"]] for u in invalid["top"]]
        )
    else:
        lines.append("None logged. Cowrie logs don't record this.")

    if result["server_logins"]:
        lines += ["", "## Accepted logins", ""]
        lines += _table(
            ["Source", "Username", "Method", "Count"],
            [
                [code(row["source"]), code(row["username"]), row["method"], row["count"]]
                for row in result["server_logins"]
            ],
        )

    hours = result["attempts_by_hour_utc"]
    busiest = max(hours)
    lines += ["", "## Attempts by hour of day", "", "```text"]
    for hour, count in enumerate(hours):
        # Any non-zero hour gets at least one mark, so quiet hours stay visible.
        bar = "#" * max(round(count / busiest * BAR_WIDTH), 1) if count else ""
        lines.append(f"{hour:02d}:00 {count:>6} {bar}".rstrip())
    lines += ["```", "", "Several days in one log are added together."]

    blocklist = result["blocklist"]
    lines += ["", "## Block suggestions (dry run)", ""]
    if blocklist["candidates"]:
        lines += [
            "Nothing here has been run. Every line is commented out. Check who owns an address "
            "before you block it.",
            "",
        ]
        lines += _table(
            ["Source", "Attempts", "Reason"],
            [[code(c["source"]), c["attempts"], c["reason"]] for c in blocklist["candidates"]],
        )
        rules = blocklist["dry_run"]
        lines += ["", "ufw:", "", "```text", *rules["ufw"], "```"]
        lines += ["", "fail2ban, one-off bans:", "", "```text", *rules["fail2ban"], "```"]
        lines += [
            "",
            "fail2ban, a jail using this report's burst threshold:",
            "",
            "```text",
            *rules["fail2ban_jail"],
            "```",
        ]
    else:
        lines.append("No address reached the threshold.")
    if blocklist["held_back"]:
        lines += ["", "Left out of the rules on purpose:", ""]
        lines += _table(
            ["Source", "Attempts", "Reason"],
            [[code(c["source"]), c["attempts"], c["reason"]] for c in blocklist["held_back"]],
        )

    lines += ["", "## Thresholds used", ""]
    lines += _table(["Setting", "Value"], [[f"`{k}`", v] for k, v in limits.items()])
    lines.append("")
    return "\n".join(lines)


def valid_jail_name(text: str) -> bool:
    return re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", text) is not None
