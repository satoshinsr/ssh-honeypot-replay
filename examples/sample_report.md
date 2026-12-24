# SSH log report

| Input | Format | Lines | Login events | Malformed |
| --- | --- | --- | --- | --- |
| `sample_auth.log` | auth | 232 | 234 | 0 |
| `sample_cowrie.jsonl` | cowrie | 90 | 38 | 0 |

Events run from 2026-03-02 03:14:00 to 2026-03-02 22:40:52 UTC.

At least one input had timestamps with no time zone. Those were read as UTC, so the hours are the server's local time if its clock was set to something else.

| Count | Total |
| --- | --- |
| Login attempts | 204 |
| Failed logins | 203 |
| Invalid user lines with no matching failure | 0 |
| Logins the honeypot let in | 1 |
| Accepted logins in auth logs (not counted as attempts) | 4 |
| Distinct sources | 14 |
| Distinct usernames | 44 |

## Accepted logins after failures

Check these first. Each one is a real login from an address that had already failed at least 5 times.

| Time (UTC) | Source | Username | Method | Earlier failures |
| --- | --- | --- | --- | --- |
| 2026-03-02 22:40:52 | `198.51.100.77` | `labuser` | password | 12 |

## Brute-force bursts

A burst is 10 or more attempts from one address within 60 seconds. Overlapping windows are joined.

| Source | Start (UTC) | End (UTC) | Attempts | Busiest window |
| --- | --- | --- | --- | --- |
| `203.0.113.45` | 2026-03-02 03:14:00 | 2026-03-02 03:16:01 | 65 | 34 |
| `198.51.100.140` | 2026-03-02 11:30:01 | 2026-03-02 11:30:33 | 18 | 18 |
| `198.51.100.77` | 2026-03-02 22:40:00 | 2026-03-02 22:40:44 | 12 | 12 |

## Top sources

| Source | Attempts | Usernames | Most tried | Distinct passwords | Pattern |
| --- | --- | --- | --- | --- | --- |
| `203.0.113.45` | 65 | 1 | `root` (65) | not logged | Targeted user |
| `198.51.100.23` | 60 | 40 | `admin` (2) | 1 | Credential stuffing or spraying |
| `203.0.113.80` | 24 | 1 | `backup` (24) | not logged | Targeted user |
| `198.51.100.140` | 18 | 1 | `root` (18) | 18 | Targeted user |
| `198.51.100.77` | 12 | 1 | `labuser` (12) | not logged | Targeted user |
| `192.0.2.101` | 3 | 1 | `deploy` (3) | not logged | Too few to label |
| `192.0.2.102` | 3 | 1 | `deploy` (3) | not logged | Too few to label |
| `192.0.2.103` | 3 | 1 | `deploy` (3) | not logged | Too few to label |
| `192.0.2.104` | 3 | 1 | `deploy` (3) | not logged | Too few to label |
| `192.0.2.105` | 3 | 1 | `deploy` (3) | not logged | Too few to label |

The pattern is a heuristic. Many names tried a few times each is labelled as stuffing or spraying, and one name taking most of the attempts is labelled as targeted.

## Top usernames

| Username | Attempts | Sources |
| --- | --- | --- |
| `root` | 83 | 2 |
| `backup` | 24 | 1 |
| `deploy` | 24 | 8 |
| `labuser` | 13 | 2 |
| `admin` | 2 | 1 |
| `ftpuser` | 2 | 1 |
| `git` | 2 | 1 |
| `guest` | 2 | 1 |
| `oracle` | 2 | 1 |
| `postgres` | 2 | 1 |

Tried from 5 or more addresses: `deploy` (8 sources).

## Usernames that don't exist on the server

sshd rejected 41 distinct names as invalid. The table shows up to 10.

| Username | Attempts |
| --- | --- |
| `deploy` | 24 |
| `admin` | 1 |
| `ftpuser` | 1 |
| `git` | 1 |
| `guest` | 1 |
| `oracle` | 1 |
| `postgres` | 1 |
| `test` | 1 |
| `ubuntu` | 1 |
| `user01` | 1 |

## Accepted logins

| Source | Username | Method | Count |
| --- | --- | --- | --- |
| `192.0.2.10` | `labuser` | publickey | 2 |
| `192.0.2.10` | `labuser` | password | 1 |
| `198.51.100.77` | `labuser` | password | 1 |

## Attempts by hour of day

```text
00:00      0
01:00      0
02:00      0
03:00     65 ##############################
04:00     60 ############################
05:00      6 ###
06:00      6 ###
07:00      6 ###
08:00      6 ###
09:00      0
10:00      0
11:00     18 ########
12:00      0
13:00      1 #
14:00      0
15:00      0
16:00      0
17:00      0
18:00      0
19:00     12 ######
20:00     12 ######
21:00      0
22:00     12 ######
23:00      0
```

Several days in one log are added together.

## Block suggestions (dry run)

Nothing here has been run. Every line is commented out. Check who owns an address before you block it.

| Source | Attempts | Reason |
| --- | --- | --- |
| `203.0.113.45` | 65 | burst and at least 20 attempts |
| `198.51.100.23` | 60 | at least 20 attempts |
| `203.0.113.80` | 24 | at least 20 attempts |
| `198.51.100.140` | 18 | burst |

ufw:

```text
# sudo ufw prepend deny proto tcp from 203.0.113.45 to any port 22
# sudo ufw prepend deny proto tcp from 198.51.100.23 to any port 22
# sudo ufw prepend deny proto tcp from 203.0.113.80 to any port 22
# sudo ufw prepend deny proto tcp from 198.51.100.140 to any port 22
```

fail2ban, one-off bans:

```text
# sudo fail2ban-client set sshd banip 203.0.113.45
# sudo fail2ban-client set sshd banip 198.51.100.23
# sudo fail2ban-client set sshd banip 203.0.113.80
# sudo fail2ban-client set sshd banip 198.51.100.140
```

fail2ban, a jail using this report's burst threshold:

```text
# [sshd]
# enabled = true
# port = 22
# maxretry = 10
# findtime = 60
# bantime = 3600
```

Left out of the rules on purpose:

| Source | Attempts | Reason |
| --- | --- | --- |
| `198.51.100.77` | 12 | Also has an accepted login. Investigate it first |

## Thresholds used

| Setting | Value |
| --- | --- |
| `burst_attempts` | 10 |
| `burst_window` | 60 |
| `pattern_min` | 10 |
| `stuffing_users` | 10 |
| `stuffing_ratio` | 3.0 |
| `targeted_share` | 0.8 |
| `distributed_sources` | 5 |
| `suspect_failures` | 5 |
| `block_min` | 20 |
