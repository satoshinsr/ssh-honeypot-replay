# How it works

These are the exact counting rules. The [field guide](FIELD_GUIDE.md) covers the code structure and how to change it.

## Which lines count

From `auth.log`, only lines written by `sshd`, `sshd-session` or `sshd-auth` are read. OpenSSH 9.8 moved the login messages to `sshd-session`, so a filter on `sshd[` alone finds nothing on a newer server.

| Message | Treated as |
| --- | --- |
| `Failed password for root from ...` | A failed attempt |
| `Failed keyboard-interactive/pam for root from ...` | A failed attempt |
| `Failed password for invalid user bob from ...` | A failed attempt on a name that doesn't exist |
| `Invalid user bob from ...` | An attempt only if the same address has no failed login for `bob` |
| `Accepted <method> for labuser from ...` | A real login. Not an attempt |
| `message repeated 5 times: [ ... ]` | The inner message, five times |
| Anything else, including `Failed publickey` | Skipped |

sshd writes both an `Invalid user` line and a `Failed password` line for the same try. Counting both would double the total. A key-only server writes just the first, which is why it still counts when it stands alone.

`Failed publickey` is skipped because an ordinary client offers each of its keys in turn until one works.

From Cowrie, `cowrie.login.failed` and `cowrie.login.success` both count as attempts. A success there means the honeypot chose to let the visitor in. It says nothing about a real server, so it never appears under "Accepted logins after failures".

A line that should have been readable but wasn't, such as broken JSON or 30 February, is counted as malformed and skipped.

## Addresses and usernames

The username is whatever the client sent. Someone can log in as `x from 192.0.2.1 port 22 ssh2` to make a careless parser blame `192.0.2.1`. The patterns in `parsers.py` take the last address on the line, which is the one sshd wrote.

IPv4-mapped IPv6 addresses such as `::ffff:192.0.2.1` are stored as IPv4. Text that isn't an IP address is kept for the tables, but it never reaches a block rule.

## Time

Everything is converted to UTC. Traditional syslog timestamps carry neither a year nor a zone:

- **Year:** `--year` is the year of the newest line. Each time the month jumps back by six or more, reading down the file, the lines above belong to the year before.
- **Zone:** these times are read as if they were UTC, and the report says so. If the server runs on local time and Cowrie logs in UTC, the two will be out of step by the offset.

## Bursts

For each address, attempts are sorted by time and a window slides over them. Whenever the window holds `--burst-attempts` or more, it is part of a burst. A gap of exactly `--burst-window` seconds is still inside. Windows that share an attempt are joined, so one long attack is one row. "Busiest window" is the most attempts any single window held.

## Pattern labels

Each address gets the first label that fits:

1. Fewer than `--pattern-min` attempts: **Too few to label**.
2. One username has at least `--targeted-share` of the attempts: **Targeted user**.
3. At least `--stuffing-users` usernames, averaging no more than `--stuffing-ratio` attempts each: **Credential stuffing or spraying**.
4. Otherwise: **Mixed**.

The "Distinct passwords" column only covers Cowrie events, because `auth.log` doesn't hold passwords. An address seen in both logs can show 60 attempts and one password.

## Accepted logins after failures

Events from `auth.log` are read in time order. An accepted login is listed when its address already had `--suspect-failures` failed logins, on any username, at any earlier point in the log. The failures don't have to be recent.

## Block suggestions

An address is a candidate if it had a burst or at least `--block-min` attempts. It is then held back, with the reason shown, if any of these is true:

- it isn't an IP address
- it is a loopback, unspecified or multicast address
- it falls inside an `--allow` range
- it has an accepted login in an `auth.log`

What's left is written out by `ufw_rules()` and `fail2ban_rules()`. The `ufw` lines use `prepend` because `ufw` stops at the first match, so a deny added after `allow 22/tcp` would do nothing. The jail snippet copies the burst threshold into `maxretry` and `findtime`.

Private addresses such as `10.0.0.0/8` are not held back. A machine on your own network guessing passwords is worth knowing about.
