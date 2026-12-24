# Field guide

This is the long version: what ssh-honeypot-replay is for, how the code is put together, what happens when you run it, and how to change it without breaking it. The [README](../README.md) is enough if you only want to run the tool. [HOW_IT_WORKS.md](HOW_IT_WORKS.md) has the exact counting rules.

## 1. What it does

Put an SSH server on the internet and strangers start guessing passwords. Most of it is noise. The useful questions are which addresses are doing it, whether they're after one account or trying everything, and whether any of them got in.

You can answer those with `grep`, `awk` and `sort | uniq -c`, and it's worth doing that by hand once. This tool answers them in one pass and puts the results on a page you can hand to someone else.

It reads two kinds of log:

- **`auth.log`**, where OpenSSH records logins on a real server.
- **Cowrie JSON**, from a honeypot that pretends to be an SSH server and records what visitors try.

"Replay" means going back over a saved log. Nothing is sent to a server, and no attack is repeated.

| Section of the report | The question it answers |
| --- | --- |
| Accepted logins after failures | Did somebody guess right? |
| Brute-force bursts | Who was hammering the server, and when? |
| Top sources, with a pattern label | Are they after one account or trying lots? |
| Top usernames | Which accounts do attackers expect to find? |
| Attempts by hour of day | Is it constant, or does it come in waves? |
| Block suggestions | What would I type if I decided to block them? |

## 2. How it was built

### The pieces

```text
auth.log      Cowrie JSON
    |              |
    v              v
parsers.py      parse_file()    -> ParsedLog, holding Event objects
    |
    v
analysis.py     analyse()       -> Analysis      counts, rules, candidates
    |
    v
report.py       build_result()  -> dict          one structure for both outputs
    |                |
    |                +-> json.dumps() in cli.py  --json FILE
    v
report.py       render_markdown() -> str         stdout or --out FILE
```

`ssh_honeypot_replay/cli.py` runs those steps in order. `ssh_honeypot_replay/__main__.py` only exists so that `python -m ssh_honeypot_replay` works.

**`ssh_honeypot_replay/parsers.py`** has `parse_auth_lines()` and `parse_cowrie_lines()`. Both return a `ParsedLog` full of `Event` objects: time, kind, source, username and where it came from. `_parse_message()` holds the matching for sshd messages. `parse_file()` opens the file, plain or gzip, and calls `detect_format()` to choose a parser.

**`ssh_honeypot_replay/analysis.py`** starts with `Limits`, the dataclass with every threshold. `analyse()` calls the rest:

| Function | Job |
| --- | --- |
| `select_attempts()` | Drops the duplicate "Invalid user" lines |
| `summarise_sources()`, `label_pattern()` | One row per address, with its label |
| `find_bursts()` | The sliding window |
| `find_suspect_logins()` | Accepted logins that follow failures |
| `choose_blocks()` | Splits noisy addresses into "suggest" and "hold back" |

**`ssh_honeypot_replay/report.py`** has `build_result()` and `render_markdown()`, plus the three functions that write rule text: `ufw_rules()`, `fail2ban_rules()` and `fail2ban_jail()`. `code()` makes logged text safe to print.

**`scripts/generate_sample_logs.py`** writes the two example logs.

### Choices, and what was turned down

**One event type for both formats.** Separate reports for each format would have been simpler to write. An address that hits both your honeypot and your real server is the interesting case, though, and you only see it if the events are together.

**Events in memory, not streamed.** The burst rule needs attempts in time order, and files can be given in any order. Holding everything costs memory, roughly 400 MiB for half a million lines, but it keeps the code short.

**A sliding window, not fixed minutes.** Counting per clock minute splits an attack that starts at 03:14:50 across two buckets and can miss it.

**One label for stuffing and spraying.** They are different attacks. Telling them apart needs the passwords, and `auth.log` doesn't have them.

**Text rules, not an `--apply` flag.** A log is written partly by the attacker, so letting it drive a firewall automatically is a risk. `fail2ban` already does that job, with ban times and an ignore list.

**No severity score.** The tool doesn't know which accounts matter on your server.

## 3. What happens at runtime

Take this command:

```bash
python -m ssh_honeypot_replay examples/sample_auth.log examples/sample_cowrie.jsonl --year 2026 --out report.md
```

1. **Arguments.** `main()` in `cli.py` calls `build_parser()`. It stops if the same log is given twice, or if an output path is one of the inputs. The threshold options go into a `Limits` object.
2. **Reading.** `parse_file()` runs once per log. `sample_auth.log` has 232 lines and gives 234 events. One of those lines stands for five, and the lines that aren't logins are skipped.
3. **Dating.** `parse_auth_lines()` has to reach the last line before it can work out the year of the first, so it fills in dates at the end.
4. **Merging.** `main()` joins the events from all files into one list.
5. **Analysing.** `analyse()` cuts 272 events down to 204 attempts, then applies each rule.
6. **Building.** `build_result()` cuts the ranked tables to `--top` rows, calls the rule-writing functions and returns a dictionary.
7. **Writing.** `render_markdown()` turns that into text. With `--json`, the JSON file is written first. Without `--out`, the Markdown goes to the terminal.

You can compare your output with `examples/sample_report.md`. It should be identical.

### Reading the sample report

Start with "Accepted logins after failures". `198.51.100.77` failed 12 times and then got in as `labuser`. On a real server you'd stop there and find out what that session did.

Then look at `203.0.113.80`. It isn't in the burst table, because it made one guess every ten minutes, but it reached the attempt threshold. A default `fail2ban` jail counts failures over a short period and would let it carry on.

Finally, `deploy` was tried from eight addresses, three times each. None of those addresses did enough to be labelled or blocked.

### When it goes wrong

| Situation | What you see |
| --- | --- |
| File missing, empty, or a broken `.gz` | One line on stderr and exit code 2. `parse_file()` raises `LogError` and `main()` prints it |
| Output folder doesn't exist | The same, from the `OSError` handler in `main()`. If `--out` is the bad path, the JSON has already been written |
| Bad option value | An argparse usage message and exit code 2 |
| A file with no SSH logins in it | A short report saying so, and exit code 0 |
| Some unreadable lines | A normal report. The input table shows how many were malformed |
| Wrong `--year` | A normal report with the wrong dates. Nothing can detect this |

Finding an attack doesn't change the exit code. If a script needs to act on results, have it read the JSON.

## 4. Running, testing and extending it

### Run

Nothing needs installing. Copy the log somewhere you can read it and run the tool on the copy:

```bash
sudo cp /var/log/auth.log . && sudo chown "$USER" auth.log
python -m ssh_honeypot_replay auth.log --allow 192.0.2.0/24
```

Swap the `--allow` range for the addresses you administer from. On Red Hat style systems the file is `/var/log/secure`. If there is no log file at all, the logs are in the systemd journal, and this exports them in a form the parser is written to accept:

```bash
journalctl -u ssh -o short-iso > auth.log      # the unit is sshd on some systems
```

### Test

```bash
python -m pip install pytest
python -m pytest
```

| File | What it checks |
| --- | --- |
| `tests/test_parsers.py` | Both formats, timestamps, year wrap, forged usernames, bad input |
| `tests/test_analysis.py` | Each rule on both sides of its threshold |
| `tests/test_report.py` | Rule text, hostile usernames, and that no module imports anything able to run a command |
| `tests/test_cli.py` | The command itself, the committed samples, refused options |

### Add an sshd message

Say you want to count guesses at real accounts on a key-only server. sshd logs those as `Connection closed by authenticating user root 203.0.113.45 port 40022 [preauth]`.

1. Add a pattern next to `_INVALID_USER` in `parsers.py`. Keep `.*` greedy for the username and anchor the end of the line, so a forged username can't change the address.
2. Return the event fields from `_parse_message()`, passing the address through `_source()` and the username through `_clean()`.
3. Decide how it counts. The same line can follow a `Failed password` for the same connection, so `select_attempts()` needs a rule to avoid counting it twice.
4. Add tests for a normal line, a forged username and the duplicate case.

### Add another log format

Write a `parse_<name>_lines()` function that returns a `ParsedLog`, teach `detect_format()` to recognise it, and add the name to the `--format` choices in `build_parser()`. The analysis works on any `Event`, with one thing to decide: `origin`. Accepted logins from `AUTH` are treated as real access, and ones from `COWRIE` as attempts.

### Add a threshold

Add the field to `Limits` and a row to `THRESHOLDS` in `cli.py`. The names have to match, because `main()` copies them across by name. The report prints every threshold, so the committed sample changes too. Regenerate it:

```bash
python scripts/generate_sample_logs.py
python -m ssh_honeypot_replay examples/sample_auth.log examples/sample_cowrie.jsonl --year 2026 --out examples/sample_report.md
```

Until you do, `test_committed_report_is_current` fails. That is deliberate. Read the diff before you commit it, since it shows what your change did to a known log.

### Keep it safe

- Don't commit real logs. `.gitignore` blocks the usual names, but it can't stop `git add -f` or a renamed file.
- New sample traffic goes in `scripts/generate_sample_logs.py`, using `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`. A test rejects any other IPv4 address in `examples/`.
- Pass anything from a log through `code()` before it goes into Markdown.
- Only put an address into a rule after `normalise_address()` has accepted it. Python's own `ipaddress` module allows shell characters in an IPv6 zone, such as `fe80::1%$(reboot)`, so that function refuses zones altogether.

## 5. Limitations

### In the design

- It works on saved files. It doesn't follow a live log or read the journal directly.
- Only sshd login lines are read. PAM messages, `sudo` and other services are skipped.
- From Cowrie, only login events are used. Commands typed and files downloaded by visitors are ignored, and those are often the best part of a honeypot log.
- Every rule except the distributed-username list works on one address at a time, so a well-spread botnet gets through.
- There are no lookups for country, network owner or reputation. That would need a network connection.
- Timestamps with no zone are assumed to be UTC.
- A "message repeated" line has one timestamp for all its copies, so a burst can look slightly sharper than it was.
- The thresholds are starting points. They haven't been measured against labelled attacks, so there is no false positive rate to quote.

### Synthetic logs compared with real ones

Every log this has read so far was written by the test suite or by `scripts/generate_sample_logs.py`. The message formats were checked against the OpenSSH source and Cowrie's documentation, which is good evidence for the wording but not for everything around it. Real logs have rotation gaps, clock changes, lines cut in half, log shippers that add their own prefix, and distributions that patch sshd. A prefix the parser doesn't expect makes it skip the line without counting it as malformed.

So check the first real run by hand. Compare the total with this:

```bash
grep -c 'Failed password' auth.log
```

The two numbers should be close. "Message repeated" lines, keyboard-interactive failures and lone "Invalid user" lines push the tool's count higher. If the report says zero and `grep` doesn't, the line prefix is the first thing to look at.

### Not tested yet

- **Windows and macOS.** The tests have only run in an Ubuntu 24.04 container.
- **Live sources.** No export from `journalctl`, no real `auth.log` and no output from a running Cowrie has been through it.
- **The rules on a working firewall.** `ufw` and `fail2ban` accepted the syntax, except for the IPv6 `ufw` form, which couldn't be tried. No rule has been applied.
- **Large files.** The biggest was 500,115 lines.
