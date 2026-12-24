import gzip
import json
from datetime import datetime, timezone

import pytest

from ssh_honeypot_replay.parsers import (
    ACCEPTED,
    AUTH,
    COWRIE,
    FAILED,
    INVALID_USER,
    LogError,
    normalise_address,
    parse_auth_lines,
    parse_cowrie_lines,
    parse_file,
)

PREFIX = "Mar  2 03:14:00 lab-ssh01 sshd[100]: "
ROOT_FAILED = "Failed password for root from 203.0.113.45 port 40000 ssh2"


def auth(*messages, prefix=PREFIX, **kwargs):
    kwargs.setdefault("year", 2026)
    return parse_auth_lines([prefix + m + "\n" for m in messages], **kwargs)


def cowrie(**fields):
    record = {
        "eventid": "cowrie.login.failed",
        "timestamp": "2026-03-02T04:20:01.000000Z",
        "src_ip": "198.51.100.23",
        "username": "root",
        "password": "sample-pass-01",
    }
    record.update(fields)
    return json.dumps(record)


def test_failed_password():
    (event,) = auth(ROOT_FAILED).events
    assert event.kind == FAILED
    assert (event.username, event.source, event.method) == ("root", "203.0.113.45", "password")
    assert event.time == datetime(2026, 3, 2, 3, 14, tzinfo=timezone.utc)
    assert not event.unknown_user


def test_failed_password_for_invalid_user():
    (event,) = auth("Failed password for invalid user test from 192.0.2.5 port 1 ssh2").events
    assert (event.username, event.unknown_user) == ("test", True)


@pytest.mark.parametrize("tail", [" port 50000", ""])
def test_invalid_user_with_and_without_port(tail):
    (event,) = auth("Invalid user guest from 192.0.2.5" + tail).events
    assert (event.kind, event.username, event.source) == (INVALID_USER, "guest", "192.0.2.5")


@pytest.mark.parametrize(
    "message, method",
    [
        ("Accepted password for labuser from 192.0.2.10 port 5 ssh2", "password"),
        ("Accepted publickey for labuser from 192.0.2.10 port 5 ssh2: ED25519 SHA256:X", "publickey"),
        (
            "Accepted keyboard-interactive/pam for labuser from 192.0.2.10 port 5 ssh2",
            "keyboard-interactive/pam",
        ),
    ],
)
def test_accepted_logins(message, method):
    (event,) = auth(message).events
    assert (event.kind, event.username, event.method) == (ACCEPTED, "labuser", method)


def test_failed_publickey_is_not_a_guess():
    # Ordinary clients offer several keys before one works.
    assert auth("Failed publickey for labuser from 192.0.2.10 port 5 ssh2").events == []


def test_repeated_message_is_expanded():
    assert len(auth(f"message repeated 5 times: [ {ROOT_FAILED}]").events) == 5


@pytest.mark.parametrize("name", ["sshd", "sshd-session", "sshd-auth"])
def test_newer_openssh_process_names(name):
    log = auth(ROOT_FAILED, prefix=f"Mar  2 03:14:00 lab-ssh01 {name}[7]: ")
    assert len(log.events) == 1


def test_other_programs_are_ignored():
    log = auth(ROOT_FAILED, prefix="Mar  2 03:14:00 lab-ssh01 cron[7]: ")
    assert (log.lines, log.events, log.malformed) == (1, [], 0)


@pytest.mark.parametrize("kind", ["Failed password for invalid user", "Invalid user"])
def test_username_cannot_forge_the_source(kind):
    tail = "" if kind == "Invalid user" else " ssh2"
    name = "x from 192.0.2.1 port 22 ssh2"
    (event,) = auth(f"{kind} {name} from 203.0.113.9 port 40000{tail}").events
    assert (event.source, event.username) == ("203.0.113.9", name)


@pytest.mark.parametrize(
    "stamp",
    [
        "2026-03-02T04:14:00.123456+01:00",
        "2026-03-02T03:14:00Z",
        "2026-03-02T03:14:00+0000",
        "2026-03-02T03:14:00.1234567Z",
    ],
)
def test_iso_timestamps_become_utc(stamp):
    log = auth(ROOT_FAILED, prefix=f"{stamp} lab-ssh01 sshd[1]: ")
    assert log.events[0].time.replace(microsecond=0) == datetime(
        2026, 3, 2, 3, 14, tzinfo=timezone.utc
    )
    assert not log.assumed_utc


def test_year_is_that_of_the_newest_line():
    lines = [
        f"Dec 31 23:59:59 lab-ssh01 sshd[1]: {ROOT_FAILED}",
        f"Jan  1 00:00:01 lab-ssh01 sshd[1]: {ROOT_FAILED}",
    ]
    log = parse_auth_lines(lines, year=2026)
    assert [e.time.year for e in log.events] == [2025, 2026]
    assert log.assumed_utc


def test_missing_year_never_lands_in_the_future():
    now = datetime(2026, 1, 5, tzinfo=timezone.utc)
    log = parse_auth_lines([f"Dec 30 10:00:00 h sshd[1]: {ROOT_FAILED}"], now=now)
    assert log.events[0].time.year == 2025


def test_impossible_dates_are_counted_not_raised():
    lines = [
        f"Feb 30 10:00:00 h sshd[1]: {ROOT_FAILED}",
        f"Foo  1 10:00:00 h sshd[1]: {ROOT_FAILED}",
        f"2026-13-01T00:00:00Z h sshd[1]: {ROOT_FAILED}",
    ]
    log = parse_auth_lines(lines, year=2026)
    assert (log.events, log.malformed) == ([], 3)


def test_cowrie_login_events():
    lines = [
        cowrie(),
        cowrie(eventid="cowrie.login.success"),
        cowrie(eventid="cowrie.command.input"),
    ]
    log = parse_cowrie_lines(lines)
    assert [e.kind for e in log.events] == [FAILED, ACCEPTED]
    assert log.events[0].password == "sample-pass-01"
    assert log.malformed == 0


def test_cowrie_public_key_attempt_has_no_password():
    record = json.loads(cowrie())
    del record["password"]
    (event,) = parse_cowrie_lines([json.dumps(record)]).events
    assert (event.password, event.method) == (None, "publickey")


def test_cowrie_bad_lines_are_counted():
    lines = ["{broken", "[1, 2]", '{"eventid": "cowrie.login.failed"}', cowrie(timestamp="soon"), ""]
    log = parse_cowrie_lines(lines)
    assert (log.lines, log.malformed, log.events) == (5, 4, [])


def test_cowrie_lone_surrogate_can_be_written_out():
    (event,) = parse_cowrie_lines([cowrie(username="\ud800x")]).events
    event.username.encode("utf-8")


def test_password_stays_out_of_repr():
    (event,) = parse_cowrie_lines([cowrie()]).events
    assert "sample-pass" not in repr(event)


@pytest.mark.parametrize(
    "text, expected",
    [
        ("192.0.2.1", "192.0.2.1"),
        ("::ffff:192.0.2.1", "192.0.2.1"),
        ("2001:DB8:0::1", "2001:db8::1"),
        ("host.example.com", None),
        ("fe80::1%$(reboot)", None),
        ("192.0.2.1;reboot", None),
    ],
)
def test_normalise_address(text, expected):
    assert normalise_address(text) == expected


def test_format_detection_and_gzip(tmp_path):
    plain = tmp_path / "auth.log"
    plain.write_text(PREFIX + ROOT_FAILED + "\n", encoding="utf-8")
    packed = tmp_path / "cowrie.json.gz"
    with gzip.open(packed, "wt", encoding="utf-8") as handle:
        handle.write(cowrie() + "\n")
    assert parse_file(plain, year=2026).format == AUTH
    log = parse_file(packed)
    assert (log.format, len(log.events)) == (COWRIE, 1)


@pytest.mark.parametrize("name, data", [("empty.log", b""), ("bad.gz", b"not gzip")])
def test_unreadable_files(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    with pytest.raises(LogError):
        parse_file(path)
