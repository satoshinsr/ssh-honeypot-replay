# Build log

Version 0.1.0, 24 December 2026.

## Decisions

- **Standard library only.** The tool is meant to be copied to a machine that may have no internet access.
- **Two parsers, one event type.** `auth.log` and Cowrie JSON both become `Event`, so every rule works on either format or a mix.
- **Rules are comments.** Each suggested command starts with `# `. Pasting the whole block into a shell does nothing.
- **An address with a real login is never suggested for blocking.** It is either yours, and you'd lock yourself out, or it's an intruder, and you have a bigger job than a firewall rule.
- **Passwords are counted, never printed.** A failed password is often a real one with a typo.
- **No generation date in the report.** The same logs and options always give the same report, which lets a test compare it with the committed sample.

## The sample logs

`scripts/generate_sample_logs.py` writes both files with a fixed seed and clock. Nothing in them came from a real server. Addresses are all from the RFC 5737 documentation ranges, and usernames are default account names or numbered placeholders.

| Address | Part it plays |
| --- | --- |
| `203.0.113.45` | 65 guesses at `root` in two minutes, five of them in one "message repeated" line |
| `198.51.100.23` | 40 usernames once each in `auth.log`, then 20 of them again on the honeypot |
| `203.0.113.80` | One guess at `backup` every ten minutes, too slow for the burst rule |
| `198.51.100.77` | 12 failures on `labuser`, then an accepted password |
| `192.0.2.101` to `192.0.2.108` | Eight addresses sharing guesses at `deploy` |
| `198.51.100.140` | Honeypot only: 18 guesses at `root`, the last one let in |
| `192.0.2.10` | Normal use, with one mistyped password |

Each part was written to trip a particular rule. Finding all of them shows the rules work as described. It says nothing about accuracy on real traffic.

## Tested

- All 98 pytest tests passed on Python 3.10.20 and 3.13.18, in an Ubuntu 24.04 container.
- The installed `ssh-honeypot-replay` command ran on the sample under Python 3.10.
- The `auth.log` patterns were checked against the message format strings in OpenSSH's `auth.c`, and the Cowrie field names against its `docs/OUTPUT.rst`.
- `ufw` 0.36.2 accepted the suggested IPv4 rules with its own `--dry-run` flag.
- `fail2ban` 1.0.2 passed the jail snippet through its configuration test and accepted `banip` for one IPv4 and one IPv6 address. The jail had no action attached, so no firewall was changed.
- One run on a 48 MB file of 500,115 lines, made by repeating the sample, took 6.7 seconds and peaked at 408 MiB of memory on Python 3.13.

## Not tested

- Windows and macOS.
- Logs from a real server, `journalctl` or a running Cowrie.
- The IPv6 form of the `ufw` rule. The container had no IPv6, so `ufw` refused to parse it.
- Any of the rules on a live firewall.
