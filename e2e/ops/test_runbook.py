"""The RUNBOOK may only name things that exist: aspm-web commands, systemd timers, python modules, files."""
import re
from conftest import ROOT

RB = (ROOT / "docs" / "ops" / "RUNBOOK.md").read_text()


def test_every_aspm_web_command_in_the_runbook_exists():
    script = (ROOT / "deploy" / "bin" / "aspm-web").read_text()
    dispatch = set()
    for m in re.finditer(r"^  ([a-z0-9|-]+)\)", script[script.index('case "${1:-help}" in'):], re.M):
        dispatch |= set(m.group(1).split("|"))
    cmds = set(re.findall(r"aspm-web ([a-z][a-z0-9-]+)", RB))
    assert {"init", "check-env", "pin-images", "build", "up", "backup", "restore", "smoke", "e2e", "health", "proxy-ca"} <= cmds
    for c in cmds:
        assert c in dispatch, f"RUNBOOK names `aspm-web {c}` which the wrapper does not have"


def test_every_timer_and_module_named_exists():
    for t in set(re.findall(r"aspm-[a-z-]+\.timer", RB)):
        assert (ROOT / "deploy" / "systemd" / t).is_file(), t
    for m in set(re.findall(r"python -m (aspm_api[\w.]+)", RB)):
        assert (ROOT / "backend" / (m.replace(".", "/") + ".py")).is_file(), m


def test_incident_and_lifecycle_sections_are_all_there():
    for h in ("## 1. Install", "## 2. First start and the setup token", "## 4. Upgrade", "## 5. Rollback", "## 6. Backup and restore",
              "Lost authenticator device", "Locked account", "Expired or expiring certificate", "## 9. End-to-end acceptance test"):
        assert h in RB, h


def test_runbook_asks_for_no_secret_and_contains_none():
    assert "paste" in RB.lower()                              # it says never to paste
    assert not re.search(r"(?i)(password|token|secret)\s*[:=]\s*['\"]?[A-Za-z0-9+/_-]{20,}", RB)


def test_e2e_state_folder_is_ignored_by_git():
    assert ".state/" in (ROOT / "e2e" / "flow" / ".gitignore").read_text()
