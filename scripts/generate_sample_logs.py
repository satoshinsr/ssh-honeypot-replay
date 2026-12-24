"""Write the synthetic example logs.

Every address is from the RFC 5737 documentation ranges. The seed and the clock are
fixed, so the output is the same bytes each time.

    python scripts/generate_sample_logs.py [output folder]
"""

from __future__ import annotations

import json
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

DAY = datetime(2026, 3, 2)
HOST = "lab-ssh01"

ADMIN = "192.0.2.10"
BURST = "203.0.113.45"
STUFFING = "198.51.100.23"
SLOW = "203.0.113.80"
GUESSED = "198.51.100.77"
DISTRIBUTED = [f"192.0.2.{n}" for n in range(101, 109)]
HONEYPOT_ONLY = "198.51.100.140"

# Default account names and numbered placeholders. None belongs to a person.
NAMES = ["admin", "test", "guest", "ubuntu", "oracle", "postgres", "ftpuser", "git"] + [
    f"user{n:02d}" for n in range(1, 33)
]


def at(clock: str) -> datetime:
    hours, minutes, seconds = (int(part) for part in clock.split(":"))
    return DAY + timedelta(hours=hours, minutes=minutes, seconds=seconds)


def auth_lines() -> list[str]:
    rng = random.Random(2026)
    rows: list[tuple[datetime, str]] = []

    def log(moment: datetime, message: str) -> None:
        rows.append((moment, f"sshd[{rng.randint(1000, 9999)}]: {message}"))

    def failed(moment: datetime, user: str, source: str, invalid: bool = False) -> None:
        port = rng.randint(32768, 60999)
        if invalid:
            log(moment, f"Invalid user {user} from {source} port {port}")
        prefix = "invalid user " if invalid else ""
        log(moment, f"Failed password for {prefix}{user} from {source} port {port} ssh2")

    def accepted(moment: datetime, method: str, user: str, source: str) -> None:
        tail = ": ED25519 SHA256:SYNTHETIC-EXAMPLE-FINGERPRINT" if method == "publickey" else ""
        port = rng.randint(32768, 60999)
        log(moment, f"Accepted {method} for {user} from {source} port {port} ssh2{tail}")

    # Normal use: key logins, and one mistyped password.
    accepted(at("08:55:10"), "publickey", "labuser", ADMIN)
    failed(at("13:02:41"), "labuser", ADMIN)
    accepted(at("13:02:49"), "password", "labuser", ADMIN)
    accepted(at("16:30:05"), "publickey", "labuser", ADMIN)

    # Fast guessing against root, with one line that syslog collapsed.
    for n in range(60):
        failed(at("03:14:00") + timedelta(seconds=2 * n), "root", BURST)
    log(
        at("03:16:01"),
        f"message repeated 5 times: [ Failed password for root from {BURST} port 40022 ssh2]",
    )

    # Many names, one try each, slow enough to stay under the burst rule.
    for n, name in enumerate(NAMES):
        failed(at("04:00:00") + timedelta(seconds=20 * n), name, STUFFING, invalid=True)

    # One name, one try every ten minutes.
    for n in range(24):
        failed(at("05:03:00") + timedelta(minutes=10 * n), "backup", SLOW)

    # Failures followed by a login that works.
    for n in range(12):
        failed(at("22:40:00") + timedelta(seconds=4 * n), "labuser", GUESSED)
    accepted(at("22:40:52"), "password", "labuser", GUESSED)

    # Eight addresses sharing the work on one name.
    for n in range(24):
        source = DISTRIBUTED[n % len(DISTRIBUTED)]
        failed(at("19:00:00") + timedelta(minutes=5 * n), "deploy", source, invalid=True)

    # Lines the parser has to skip.
    log(at("03:16:02"), f"Connection closed by authenticating user root {BURST} port 40022 [preauth]")
    rows.append((at("08:17:01"), "CRON[2211]: pam_unix(cron:session): session opened for user root"))

    rows.sort(key=lambda row: row[0])
    return [f"{t.strftime('%b')} {t.day:>2} {t:%H:%M:%S} {HOST} {text}" for t, text in rows]


def cowrie_lines() -> list[str]:
    rng = random.Random(2027)
    rows: list[tuple[datetime, dict]] = []

    def session(moment: datetime, source: str, tries: list[tuple[str, str, bool]]) -> None:
        base = {"src_ip": source, "session": f"{rng.getrandbits(48):012x}", "sensor": "lab-decoy01"}
        rows.append((moment, {"eventid": "cowrie.session.connect", **base}))
        for n, (user, password, success) in enumerate(tries, start=1):
            event = "cowrie.login.success" if success else "cowrie.login.failed"
            rows.append(
                (
                    moment + timedelta(seconds=n),
                    {"eventid": event, "username": user, "password": password, **base},
                )
            )
        end = moment + timedelta(seconds=len(tries) + 1)
        rows.append((end, {"eventid": "cowrie.session.closed", **base}))

    # The address from auth.log that tries many names is seen here too.
    for n, name in enumerate(NAMES[:20]):
        session(at("04:20:00") + timedelta(seconds=30 * n), STUFFING, [(name, "sample-pass-00", False)])

    # Quick guessing until the honeypot lets it in.
    for n in range(6):
        guesses = [("root", f"sample-pass-{n:02d}{k}", n == 5 and k == 2) for k in range(3)]
        session(at("11:30:00") + timedelta(seconds=6 * n), HONEYPOT_ONLY, guesses)

    rows.sort(key=lambda row: row[0])
    return [
        json.dumps({**record, "timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")}) for t, record in rows
    ]


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    folder = Path(args[0]) if args else Path(__file__).resolve().parent.parent / "examples"
    folder.mkdir(parents=True, exist_ok=True)
    for name, lines in (("sample_auth.log", auth_lines()), ("sample_cowrie.jsonl", cowrie_lines())):
        (folder / name).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        print(f"{name}: {len(lines)} lines")
    return 0


if __name__ == "__main__":
    sys.exit(main())
