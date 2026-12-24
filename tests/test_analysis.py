import ipaddress
from datetime import datetime, timedelta, timezone

import pytest

from ssh_honeypot_replay.analysis import (
    LOW_VOLUME,
    MIXED,
    STUFFING,
    TARGETED,
    Limits,
    analyse,
)
from ssh_honeypot_replay.parsers import ACCEPTED, AUTH, COWRIE, FAILED, INVALID_USER, Event

START = datetime(2026, 3, 2, 3, 0, tzinfo=timezone.utc)
IP = "203.0.113.45"


def event(seconds=0, kind=FAILED, source=IP, user="root", origin=AUTH, **kwargs):
    return Event(START + timedelta(seconds=seconds), kind, source, user, origin, **kwargs)


def spread(users, gap=3600, **kwargs):
    return [event(n * gap, user=user, **kwargs) for n, user in enumerate(users)]


def test_empty_input():
    result = analyse([])
    assert (result.attempts, result.first, result.block) == (0, None, [])


def test_burst_threshold():
    assert analyse([event(n) for n in range(9)]).bursts == []
    (burst,) = analyse([event(n) for n in range(10)]).bursts
    assert (burst.source, burst.attempts, burst.peak) == (IP, 10, 10)


def test_burst_window_edge():
    limits = Limits(burst_attempts=2, burst_window=60)
    assert len(analyse([event(0), event(60)], limits).bursts) == 1
    assert analyse([event(0), event(61)], limits).bursts == []


def test_overlapping_windows_merge_and_separate_ones_do_not():
    limits = Limits(burst_attempts=3, burst_window=10)
    times = [0, 5, 10, 15, 20, 500, 501, 502]
    first, second = analyse([event(t) for t in times], limits).bursts
    assert (first.attempts, first.peak) == (5, 3)
    assert first.end - first.start == timedelta(seconds=20)
    assert second.attempts == 3


def test_burst_is_per_source_and_ignores_input_order():
    mixed = [event(n, source=f"192.0.2.{n}") for n in range(1, 21)]
    assert analyse(mixed).bursts == []
    assert len(analyse([event(n) for n in reversed(range(10))]).bursts) == 1


@pytest.mark.parametrize(
    "users, expected",
    [
        (["root"] * 9, LOW_VOLUME),
        (["root"] * 10, TARGETED),
        (["root"] * 8 + ["admin", "test"], TARGETED),
        (["root"] * 7 + ["admin", "test", "git"], MIXED),
        ([f"user{n}" for n in range(10)], STUFFING),
        ([f"user{n}" for n in range(9)] + ["user0"], MIXED),
        ([f"user{n}" for n in range(10)] * 3, STUFFING),
        ([f"user{n}" for n in range(10)] * 4, MIXED),
    ],
)
def test_pattern_labels(users, expected):
    assert analyse(spread(users)).sources[0].pattern == expected


def test_invalid_user_line_and_its_failure_count_once():
    pair = [event(0, INVALID_USER, user="bob", unknown_user=True), event(1, user="bob", unknown_user=True)]
    result = analyse(pair)
    assert (result.attempts, result.failed, result.probes) == (1, 1, 0)
    assert result.invalid_usernames == [("bob", 1)]


def test_invalid_user_alone_still_counts():
    result = analyse([event(0, INVALID_USER, user="bob", unknown_user=True)])
    assert (result.attempts, result.probes) == (1, 1)


def test_invalid_usernames_leave_out_honeypot_attempts():
    events = [event(0, user="bob", unknown_user=True), event(5, user="bob", origin=COWRIE)]
    result = analyse(events)
    assert result.usernames == [("bob", 2, 1)]
    assert result.invalid_usernames == [("bob", 1)]


def test_honeypot_success_is_an_attempt_and_server_login_is_not():
    result = analyse([event(0, ACCEPTED, origin=COWRIE), event(1, ACCEPTED, origin=AUTH)])
    assert (result.attempts, result.decoy_logins, result.server_logins) == (1, 1, 1)


def test_distinct_passwords_are_counted():
    events = [event(n, origin=COWRIE, password=f"sample-{n % 3}") for n in range(6)]
    assert analyse(events).sources[0].passwords == 3
    assert analyse([event()]).sources[0].passwords is None


def test_hours():
    hours = analyse([event(0), event(10), event(3600)]).hours
    assert (hours[3], hours[4], sum(hours), len(hours)) == (2, 1, 3, 24)


def test_distributed_username():
    sources = [f"192.0.2.{n}" for n in range(1, 6)]
    assert analyse([event(source=s) for s in sources]).distributed == [("root", 5, 5)]
    assert analyse([event(source=s) for s in sources[:4]]).distributed == []


def test_suspect_login_threshold_and_order():
    login = event(100, ACCEPTED, method="password")
    assert analyse([event(n) for n in range(4)] + [login]).suspect_logins == []
    (found,) = analyse([event(n) for n in range(5)] + [login]).suspect_logins
    assert (found.source, found.earlier_failures) == (IP, 5)
    assert analyse([login] + [event(200 + n) for n in range(5)]).suspect_logins == []


def test_honeypot_login_is_not_a_suspect_login():
    events = [event(n, origin=COWRIE) for n in range(9)] + [event(10, ACCEPTED, origin=COWRIE)]
    assert analyse(events).suspect_logins == []


def test_block_needs_volume_or_a_burst():
    assert analyse(spread(["root"] * 19)).block == []
    assert analyse(spread(["root"] * 20)).block[0].reason == "at least 20 attempts"
    assert analyse([event(n) for n in range(10)]).block[0].reason == "burst"


@pytest.mark.parametrize(
    "source, allow, reason",
    [
        ("host.example.com", [], "Not an IP address"),
        ("127.0.0.1", [], "Not a remote host address"),
        (IP, ["203.0.113.0/24"], "Covered by --allow"),
        (IP, ["2001:db8::/32", "203.0.113.45/32"], "Covered by --allow"),
    ],
)
def test_sources_held_back_from_the_blocklist(source, allow, reason):
    networks = [ipaddress.ip_network(a) for a in allow]
    result = analyse([event(n, source=source) for n in range(10)], allow=networks)
    assert result.block == []
    assert result.held_back[0].reason == reason


def test_source_with_a_real_login_is_held_back():
    result = analyse([event(n) for n in range(30)] + [event(99, ACCEPTED)])
    assert result.block == []
    assert "Investigate" in result.held_back[0].reason
