"""Count attempts, find bursts, label sources and choose block candidates."""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .parsers import ACCEPTED, AUTH, COWRIE, FAILED, INVALID_USER, Event

STUFFING = "Credential stuffing or spraying"
TARGETED = "Targeted user"
MIXED = "Mixed"
LOW_VOLUME = "Too few to label"


@dataclass(frozen=True)
class Limits:
    burst_attempts: int = 10
    burst_window: int = 60
    pattern_min: int = 10
    stuffing_users: int = 10
    stuffing_ratio: float = 3.0
    targeted_share: float = 0.8
    distributed_sources: int = 5
    suspect_failures: int = 5
    block_min: int = 20


@dataclass(frozen=True)
class Burst:
    source: str
    start: datetime
    end: datetime
    attempts: int
    peak: int


@dataclass(frozen=True)
class SourceSummary:
    source: str
    attempts: int
    usernames: int
    top_username: str
    top_username_attempts: int
    passwords: int | None
    first: datetime
    last: datetime
    pattern: str


@dataclass(frozen=True)
class SuspectLogin:
    time: datetime
    source: str
    username: str
    method: str
    earlier_failures: int


@dataclass(frozen=True)
class BlockCandidate:
    source: str
    attempts: int
    reason: str


@dataclass
class Analysis:
    first: datetime | None = None
    last: datetime | None = None
    failed: int = 0
    probes: int = 0
    decoy_logins: int = 0
    server_logins: int = 0
    attempts: int = 0
    sources: list[SourceSummary] = field(default_factory=list)
    usernames: list[tuple[str, int, int]] = field(default_factory=list)
    invalid_usernames: list[tuple[str, int]] = field(default_factory=list)
    hours: list[int] = field(default_factory=lambda: [0] * 24)
    bursts: list[Burst] = field(default_factory=list)
    distributed: list[tuple[str, int, int]] = field(default_factory=list)
    logins: list[tuple[str, str, str, int]] = field(default_factory=list)
    suspect_logins: list[SuspectLogin] = field(default_factory=list)
    block: list[BlockCandidate] = field(default_factory=list)
    held_back: list[BlockCandidate] = field(default_factory=list)


def select_attempts(events: list[Event]) -> list[Event]:
    """Pick the events that count as one attack attempt each.

    sshd writes "Invalid user bob" and then "Failed password for invalid user bob"
    for the same try. The first line only counts when that address has no failed
    login for that name, which is what a key-only server logs.
    """
    failed_pairs = {
        (e.source, e.username) for e in events if e.kind == FAILED and e.origin == AUTH
    }
    return [
        e
        for e in events
        if e.kind == FAILED
        or (e.kind == INVALID_USER and (e.source, e.username) not in failed_pairs)
        or (e.kind == ACCEPTED and e.origin == COWRIE)
    ]


def find_bursts(attempts: list[Event], limits: Limits) -> list[Burst]:
    """Slide a window over each source and merge the windows that overlap."""
    window = timedelta(seconds=limits.burst_window)
    times: dict[str, list[datetime]] = defaultdict(list)
    for event in attempts:
        times[event.source].append(event.time)

    bursts = []
    for source, moments in times.items():
        moments.sort()
        spans: list[list[int]] = []  # [first index, last index, busiest window]
        left = 0
        for right, moment in enumerate(moments):
            while moment - moments[left] > window:
                left += 1
            size = right - left + 1
            if size < limits.burst_attempts:
                continue
            if spans and left <= spans[-1][1]:
                spans[-1][1] = right
                spans[-1][2] = max(spans[-1][2], size)
            else:
                spans.append([left, right, size])
        bursts.extend(
            Burst(source, moments[start], moments[end], end - start + 1, peak)
            for start, end, peak in spans
        )
    return sorted(bursts, key=lambda b: (b.start, b.source))


def label_pattern(per_user: Counter, limits: Limits) -> str:
    """Compare how many names a source tried with how hard it tried each one."""
    attempts = sum(per_user.values())
    if attempts < limits.pattern_min:
        return LOW_VOLUME
    if max(per_user.values()) / attempts >= limits.targeted_share:
        return TARGETED
    if (
        len(per_user) >= limits.stuffing_users
        and attempts / len(per_user) <= limits.stuffing_ratio
    ):
        return STUFFING
    return MIXED


def summarise_sources(attempts: list[Event], limits: Limits) -> list[SourceSummary]:
    grouped: dict[str, list[Event]] = defaultdict(list)
    for event in attempts:
        grouped[event.source].append(event)

    summaries = []
    for source, events in grouped.items():
        per_user = Counter(e.username for e in events)
        top_username, top_count = min(per_user.items(), key=lambda item: (-item[1], item[0]))
        passwords = {e.password for e in events if e.password is not None}
        summaries.append(
            SourceSummary(
                source=source,
                attempts=len(events),
                usernames=len(per_user),
                top_username=top_username,
                top_username_attempts=top_count,
                passwords=len(passwords) if passwords else None,
                first=min(e.time for e in events),
                last=max(e.time for e in events),
                pattern=label_pattern(per_user, limits),
            )
        )
    return sorted(summaries, key=lambda s: (-s.attempts, s.source))


def find_suspect_logins(events: list[Event], limits: Limits) -> list[SuspectLogin]:
    """Accepted logins on a real server that follow failures from the same address."""
    failures: Counter = Counter()
    found = []
    # The sort is stable, so events in the same second keep their file order.
    for event in sorted(events, key=lambda e: e.time):
        if event.origin != AUTH:
            continue
        if event.kind == FAILED:
            failures[event.source] += 1
        elif event.kind == ACCEPTED and failures[event.source] >= limits.suspect_failures:
            found.append(
                SuspectLogin(
                    event.time, event.source, event.username, event.method, failures[event.source]
                )
            )
    return found


def choose_blocks(
    analysis: Analysis, events: list[Event], limits: Limits, allow: list
) -> tuple[list[BlockCandidate], list[BlockCandidate]]:
    """Split noisy sources into ones to suggest blocking and ones to leave alone."""
    burst_sources = {b.source for b in analysis.bursts}
    logged_in = {e.source for e in events if e.kind == ACCEPTED and e.origin == AUTH}
    block, held_back = [], []
    for summary in analysis.sources:
        noisy = summary.attempts >= limits.block_min
        if not noisy and summary.source not in burst_sources:
            continue
        try:
            address = ipaddress.ip_address(summary.source)
        except ValueError:
            address = None
        if address is None:
            target, reason = held_back, "Not an IP address"
        elif address.is_loopback or address.is_unspecified or address.is_multicast:
            target, reason = held_back, "Not a remote host address"
        elif any(address in network for network in allow):
            target, reason = held_back, "Covered by --allow"
        elif summary.source in logged_in:
            target, reason = held_back, "Also has an accepted login. Investigate it first"
        else:
            reasons = []
            if summary.source in burst_sources:
                reasons.append("burst")
            if noisy:
                reasons.append(f"at least {limits.block_min} attempts")
            target, reason = block, " and ".join(reasons)
        target.append(BlockCandidate(summary.source, summary.attempts, reason))
    return block, held_back


def analyse(events: list[Event], limits: Limits = Limits(), allow: list | None = None) -> Analysis:
    result = Analysis()
    if not events:
        return result
    attempts = select_attempts(events)

    result.first = min(e.time for e in events)
    result.last = max(e.time for e in events)
    result.attempts = len(attempts)
    result.failed = sum(e.kind == FAILED for e in attempts)
    result.probes = sum(e.kind == INVALID_USER for e in attempts)
    result.decoy_logins = sum(e.kind == ACCEPTED for e in attempts)
    result.sources = summarise_sources(attempts, limits)

    per_user = Counter(e.username for e in attempts)
    user_sources: dict[str, set[str]] = defaultdict(set)
    for event in attempts:
        user_sources[event.username].add(event.source)
        result.hours[event.time.hour] += 1
    ranked = sorted(per_user.items(), key=lambda item: (-item[1], item[0]))
    result.usernames = [(name, count, len(user_sources[name])) for name, count in ranked]
    result.distributed = [
        row for row in result.usernames if row[2] >= limits.distributed_sources
    ]

    # Names that don't exist on the server. Cowrie doesn't make that distinction.
    unknown = Counter(e.username for e in attempts if e.unknown_user)
    result.invalid_usernames = sorted(unknown.items(), key=lambda item: (-item[1], item[0]))

    accepted = Counter(
        (e.source, e.username, e.method)
        for e in events
        if e.kind == ACCEPTED and e.origin == AUTH
    )
    result.server_logins = sum(accepted.values())
    result.logins = sorted(
        ((*key, count) for key, count in accepted.items()), key=lambda row: (-row[3], row[:3])
    )
    result.suspect_logins = find_suspect_logins(events, limits)
    result.bursts = find_bursts(attempts, limits)
    result.block, result.held_back = choose_blocks(result, events, limits, allow or [])
    return result
