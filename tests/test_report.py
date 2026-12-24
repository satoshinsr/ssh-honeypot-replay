import ast
from pathlib import Path

import pytest

import ssh_honeypot_replay
from ssh_honeypot_replay.analysis import BlockCandidate, Limits
from ssh_honeypot_replay.report import code, fail2ban_jail, fail2ban_rules, ufw_rules

BLOCK = [BlockCandidate("203.0.113.45", 65, "burst"), BlockCandidate("2001:db8::5", 20, "volume")]


def test_ufw_rules():
    assert ufw_rules(BLOCK, 2222) == [
        "# sudo ufw prepend deny proto tcp from 203.0.113.45 to any port 2222",
        "# sudo ufw prepend deny proto tcp from 2001:db8::5 to any port 2222",
    ]


def test_fail2ban_rules():
    assert fail2ban_rules(BLOCK, "sshd") == [
        "# sudo fail2ban-client set sshd banip 203.0.113.45",
        "# sudo fail2ban-client set sshd banip 2001:db8::5",
    ]


def test_every_generated_line_is_a_comment():
    lines = ufw_rules(BLOCK, 22) + fail2ban_rules(BLOCK, "sshd") + fail2ban_jail(Limits(), "sshd", 22)
    assert lines and all(line.startswith("# ") for line in lines)


@pytest.mark.parametrize("source", ["host.example.com", "192.0.2.1; reboot", "fe80::1%$(reboot)"])
def test_rules_refuse_anything_but_an_address(source):
    bad = [BlockCandidate(source, 99, "burst")]
    assert ufw_rules(bad, 22) == fail2ban_rules(bad, "sshd") == []


def test_jail_follows_the_burst_threshold():
    jail = fail2ban_jail(Limits(burst_attempts=7, burst_window=90), "sshd", 22)
    assert "# maxretry = 7" in jail and "# findtime = 90" in jail


@pytest.mark.parametrize(
    "text, expected",
    [
        ("root", "`root`"),
        ("a|b`c", "`a\u00a6b'c`"),
        ("a\nb", "`a\ufffdb`"),
        ("\u202eevil", "`\ufffdevil`"),
        ("  ", "(blank)"),
        ("x" * 200, "`" + "x" * 77 + "...`"),
    ],
)
def test_code_contains_hostile_text(text, expected):
    assert code(text) == expected


def test_package_cannot_run_commands_or_open_sockets():
    banned = {"subprocess", "os", "socket", "ctypes", "pty", "shutil", "urllib", "http"}
    for path in Path(ssh_honeypot_replay.__file__).parent.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module]
            assert not {n.split(".")[0] for n in names} & banned, path.name
