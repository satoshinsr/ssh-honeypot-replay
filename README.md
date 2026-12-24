# ssh-honeypot-replay

Reads saved SSH logs and writes a Markdown report on who was guessing passwords, which usernames they tried, when they did it, and whether anyone got in. It takes OpenSSH `auth.log` files and Cowrie honeypot JSON logs, separately or together. It runs offline and needs nothing beyond Python.

[Field guide](docs/FIELD_GUIDE.md) · [How it works](docs/HOW_IT_WORKS.md) · [Build log](docs/BUILD_LOG.md) · [Sample report](examples/sample_report.md) · [Licence](LICENSE)

The report ends with suggested `ufw` and `fail2ban` rules. They are printed as commented-out text. The tool has no code that runs a command or opens a network connection.

## Quickstart

You need Python 3.10 or newer. From the project root:

```bash
python -m ssh_honeypot_replay examples/sample_auth.log examples/sample_cowrie.jsonl --year 2026
```

That prints the report to the terminal. To save it, with a JSON copy:

```bash
python -m ssh_honeypot_replay auth.log auth.log.2.gz --out report.md --json report.json
```

`python -m pip install .` also gives you an `ssh-honeypot-replay` command that takes the same arguments. The format of each file is detected from its first line, and `.gz` files are opened directly. Existing output files are overwritten, but the tool refuses to write over an input log.

Traditional syslog timestamps such as `Mar  2 03:14:00` have no year. `--year` says which year the newest line belongs to. Without it, the current year is used, or last year if that would put the log in the future.

## What it reports

From the bundled sample:

| Source | Attempts | Usernames | Pattern | Suggested for blocking |
| --- | --- | --- | --- | --- |
| `203.0.113.45` | 65 | 1 | Targeted user, in a burst | Yes |
| `198.51.100.23` | 60 | 40 | Credential stuffing or spraying | Yes |
| `203.0.113.80` | 24 | 1 | Targeted user, one try every ten minutes | Yes |
| `198.51.100.77` | 12 | 1 | Targeted user, then a login that worked | No, investigate it first |

The last row is the one that matters. Twelve failures and then an accepted password means somebody may be on the server, and a firewall rule won't fix that. The report puts these logins at the top.

It also lists top usernames, names that don't exist on the server, usernames tried from many addresses, and attempts by hour of day.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--burst-attempts`, `--burst-window` | 10, 60 | Attempts from one address within this many seconds make a burst |
| `--pattern-min` | 10 | Attempts needed before a source gets a pattern label |
| `--stuffing-users`, `--stuffing-ratio` | 10, 3 | At least this many usernames, with at most this many attempts each on average |
| `--targeted-share` | 0.8 | Share of a source's attempts on one username |
| `--distributed-sources` | 5 | Addresses trying the same username before it is listed |
| `--suspect-failures` | 5 | Earlier failures from an address before its accepted login is flagged |
| `--block-min` | 20 | Attempts that make an address a block candidate. A burst does too |
| `--allow` | none | Address or CIDR range that is never suggested. Repeatable |
| `--ssh-port`, `--jail` | 22, `sshd` | Used in the text of the rules |
| `--top` | 10 | Rows per ranked table |

The defaults are starting points I chose, not values measured against labelled attacks. The report prints the ones it used.

## Before you use a block rule

- Pass your own admin addresses with `--allow`. An address with an accepted login is already left out of the rules, but one you haven't logged in from recently won't be.
- One address can be a whole office or a mobile network behind NAT.
- Attack addresses change hands. A permanent rule based on last month's log mostly blocks people who had nothing to do with it, so the `fail2ban` jail in the report uses a one-hour ban.
- On the honeypot itself, blocking defeats the point. Use those addresses on the servers you're protecting.

Key-only SSH does more for a server than any blocklist.

## False positives and misses

- A script with an old password looks like a targeted attack. So does a person who keeps mistyping.
- A botnet that sends two attempts from each address stays under every per-address rule. The "tried from many addresses" line catches some of that, if the username repeats.
- `auth.log` never records the password, so stuffing (leaked pairs) and spraying (one password, many names) can't be told apart there. They share one label.
- On a key-only server, guesses at names that do exist aren't counted. sshd logs those as closed connections, which this tool skips.

## Handling logs

SSH logs hold IP addresses, which can count as personal data under UK GDPR, and people do type passwords at the username prompt. Cowrie logs hold every password tried. The report leaves passwords out and only counts distinct ones, but it prints usernames as logged. Read it before you share it. `.gitignore` blocks `.log` and `.jsonl` files other than the two synthetic samples.

## Layout

| Path | Contents |
| --- | --- |
| `ssh_honeypot_replay/parsers.py` | Turns both log formats into one list of events |
| `ssh_honeypot_replay/analysis.py` | Counts, bursts, pattern labels, block candidates |
| `ssh_honeypot_replay/report.py` | JSON structure, Markdown, dry-run rule text |
| `ssh_honeypot_replay/cli.py` | Arguments, file handling, exit codes |
| `scripts/generate_sample_logs.py` | Writes the two synthetic logs |
| `examples/` | The synthetic logs and the report made from them |
| `tests/` | pytest tests |

## Tests

```bash
python -m pip install pytest
python -m pytest
```

There are 98 tests. They pass on Linux with Python 3.10 and 3.13. Windows and macOS are untested, and so are logs from a real server or a running Cowrie. The [build log](docs/BUILD_LOG.md) has the details.

## Licence

[MIT](LICENSE).
