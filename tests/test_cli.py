import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from ssh_honeypot_replay.cli import main

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
SAMPLES = [str(EXAMPLES / "sample_auth.log"), str(EXAMPLES / "sample_cowrie.jsonl")]
DOCUMENTATION = [
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]


def test_committed_logs_match_the_generator(tmp_path):
    script = ROOT / "scripts" / "generate_sample_logs.py"
    subprocess.run([sys.executable, str(script), str(tmp_path)], check=True, capture_output=True)
    for name in ("sample_auth.log", "sample_cowrie.jsonl"):
        assert (tmp_path / name).read_bytes() == (EXAMPLES / name).read_bytes()


def test_committed_report_is_current(tmp_path):
    out = tmp_path / "report.md"
    assert main([*SAMPLES, "--year", "2026", "--out", str(out)]) == 0
    assert out.read_bytes() == (EXAMPLES / "sample_report.md").read_bytes()


def test_samples_only_use_documentation_addresses():
    for path in EXAMPLES.iterdir():
        for text in re.findall(r"\d+\.\d+\.\d+\.\d+", path.read_text(encoding="utf-8")):
            assert any(ipaddress.ip_address(text) in net for net in DOCUMENTATION), text


def test_sample_findings(tmp_path):
    out = tmp_path / "result.json"
    assert main([*SAMPLES, "--year", "2026", "--json", str(out), "--out", str(tmp_path / "r.md")]) == 0
    result = json.loads(out.read_text(encoding="utf-8"))
    patterns = {s["source"]: s["pattern"] for s in result["top_sources"]}
    assert patterns["198.51.100.23"] == "Credential stuffing or spraying"
    assert patterns["203.0.113.80"] == "Targeted user"
    assert [b["source"] for b in result["bursts"]] == ["203.0.113.45", "198.51.100.140", "198.51.100.77"]
    assert [s["source"] for s in result["suspect_logins"]] == ["198.51.100.77"]
    assert [u["username"] for u in result["distributed_usernames"]] == ["deploy"]
    assert [c["source"] for c in result["blocklist"]["held_back"]] == ["198.51.100.77"]


def test_passwords_never_reach_the_output(tmp_path):
    out, data = tmp_path / "r.md", tmp_path / "r.json"
    main([SAMPLES[1], "--out", str(out), "--json", str(data)])
    assert "sample-pass" in Path(SAMPLES[1]).read_text(encoding="utf-8")
    assert "sample-pass" not in out.read_text(encoding="utf-8") + data.read_text(encoding="utf-8")


def test_stdout_and_module_entry_point():
    run = subprocess.run(
        [sys.executable, "-m", "ssh_honeypot_replay", *SAMPLES, "--year", "2026"],
        cwd=ROOT,
        capture_output=True,
    )
    assert run.returncode == 0
    assert run.stdout.decode().replace("\r\n", "\n").startswith("# SSH log report\n")


def test_options_reach_the_rules(capsys):
    args = ["--ssh-port", "2222", "--jail", "lab", "--allow", "203.0.113.0/24", "--allow", "198.51.100.23"]
    assert main([*SAMPLES, "--year", "2026", *args]) == 0
    out = capsys.readouterr().out
    assert "from 198.51.100.140 to any port 2222" in out
    assert "set lab banip 198.51.100.140" in out
    assert "from 203.0.113.45 to" not in out and "banip 198.51.100.23" not in out


def test_quiet_log(tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text("Mar  2 03:14:00 h cron[1]: nothing to see\n", encoding="utf-8")
    assert main([str(log)]) == 0
    assert "No SSH login events were found" in capsys.readouterr().out


@pytest.mark.parametrize(
    "extra",
    [
        ["--burst-attempts", "0"],
        ["--burst-window", "90000"],
        ["--targeted-share", "1.5"],
        ["--stuffing-ratio", "nan"],
        ["--ssh-port", "70000"],
        ["--jail", "x; reboot"],
        ["--allow", "lab"],
        ["--year", "12"],
        ["--out", SAMPLES[0]],
        ["--out", "same.md", "--json", "same.md"],
        [SAMPLES[0]],
    ],
)
def test_bad_arguments(extra, capsys):
    with pytest.raises(SystemExit) as stop:
        main([SAMPLES[0], *extra])
    assert stop.value.code == 2


def test_missing_file_and_bad_output_folder(tmp_path, capsys):
    assert main([str(tmp_path / "missing.log")]) == 2
    assert main([*SAMPLES, "--out", str(tmp_path / "none" / "r.md")]) == 2
    err = capsys.readouterr().err
    assert "cannot read" in err and "cannot write output" in err
