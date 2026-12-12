"""Step B: the rendered aspm-api.service (systemd mode, the recommended mode for the owner's VM-1)."""
import re
import shutil
import subprocess

import pytest

from conftest import ROOT, run_web


@pytest.fixture()
def unit(project):
    run_web(project, "init", "--mode", "systemd")
    r = run_web(project, "render-units", "--user", "root")        # root exists everywhere; the real default user is aspm
    path = project / "deploy/systemd/rendered/aspm-api.service"
    assert path.is_file(), r.stdout + r.stderr
    return project, path, path.read_text()


def test_render_fills_every_placeholder(unit):
    project, _, text = unit
    assert not re.search(r"@[A-Z_]+@", text)
    assert f"WorkingDirectory={project}" in text and f"EnvironmentFile={project}/deploy/web-secrets/api.env" in text
    assert f"ExecStart={project}/deploy/api/entrypoint.sh serve" in text
    assert "MemoryMax=640M" in text
    data = re.search(r"ASPM_DATA_DIR='([^']+)'", (project / ".env").read_text()).group(1)
    assert f"ReadWritePaths={data}" in text


def test_default_user_is_the_daemons_user_aspm(project):
    run_web(project, "init", "--mode", "systemd")
    run_web(project, "render-units")
    text = (project / "deploy/systemd/rendered/aspm-api.service").read_text()
    assert "\nUser=aspm\n" in text and "\nGroup=aspm\n" in text


def test_unit_has_no_privilege_no_docker_and_no_orchestrator_secrets(unit):
    project, _, text = unit
    assert "SupplementaryGroups" not in text, "the API must not get the docker group the daemon unit has"
    assert re.search(r"^CapabilityBoundingSet=$", text, re.M) and re.search(r"^AmbientCapabilities=$", text, re.M)
    assert "NoNewPrivileges=yes" in text and "ProtectSystem=strict" in text and "PrivateTmp=yes" in text
    inacc = re.search(r"^InaccessiblePaths=(.*)$", text, re.M).group(1)
    assert "/run/docker.sock" in inacc and "/var/run/docker.sock" in inacc and f"{project}/secrets" in inacc
    assert "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX" in text
    assert "ASPM_API_HOST=127.0.0.1" in text, "the API listens on loopback only; the proxy is the public entry"


def test_unit_waits_for_the_database_and_restarts_on_failure(unit):
    _, _, text = unit
    assert "/dev/tcp/127.0.0.1/5433" in text and "Restart=on-failure" in text


@pytest.mark.skipif(not shutil.which("systemd-analyze"), reason="systemd-analyze not available")
def test_systemd_analyze_accepts_the_unit(unit):
    _, path, _ = unit
    r = subprocess.run(["systemd-analyze", "verify", str(path)], capture_output=True, text=True)
    bad = [l for l in (r.stdout + r.stderr).splitlines() if l.strip() and "Failed to" in l and "bus" not in l.lower() and "connect" not in l.lower()]
    assert not bad, r.stdout + r.stderr


@pytest.mark.skipif(not shutil.which("systemd-analyze"), reason="systemd-analyze not available")
def test_sandbox_score_is_good(unit):
    _, path, _ = unit
    r = subprocess.run(["systemd-analyze", "security", "--offline=true", str(path)], capture_output=True, text=True)
    m = re.search(r"Overall exposure level for .*?:\s*([0-9.]+)", r.stdout + r.stderr)
    if not m:
        pytest.skip("this systemd-analyze cannot score offline")
    assert float(m.group(1)) <= 3.0, r.stdout[-800:]


def test_compose_mode_renders_the_timers_but_no_api_unit(project):
    run_web(project, "init")
    r = run_web(project, "render-units")
    out = project / "deploy/systemd/rendered"
    assert not (out / "aspm-api.service").exists()
    for u in ("aspm-identity-backup", "aspm-maintenance-flush", "aspm-maintenance-housekeeping", "aspm-audit-purge"):
        assert (out / f"{u}.service").is_file() and (out / f"{u}.timer").is_file()
    assert "aspm-api" not in r.stdout.replace("aspm-api-", "")


UNITS = {"aspm-identity-backup": "backup", "aspm-maintenance-flush": "maintenance flush", "aspm-maintenance-housekeeping": "maintenance housekeeping",
         "aspm-audit-purge": "maintenance purge"}


@pytest.fixture()
def timers(project):
    run_web(project, "init", "--mode", "systemd")
    run_web(project, "render-units", "--user", "root")
    return project, project / "deploy/systemd/rendered"


def test_timer_services_run_aspm_web_as_the_chosen_user_with_a_sandbox(timers):
    project, out = timers
    for name, cmd in UNITS.items():
        t = (out / f"{name}.service").read_text()
        assert not re.search(r"@[A-Z_]+@", t), name
        assert f"ExecStart={project}/deploy/bin/aspm-web {cmd}\n" in t
        assert "Type=oneshot" in t and "\nUser=root\n" in t and "NoNewPrivileges=yes" in t and "ProtectSystem=strict" in t
        assert "SupplementaryGroups=docker" in t, "these jobs talk to Docker; the API unit does not get the group"
    backup = (out / "aspm-identity-backup.service").read_text()
    assert f"ReadWritePaths={project}/backups" in backup
    assert "ReadWritePaths" not in (out / "aspm-maintenance-flush.service").read_text()


def test_the_api_unit_still_has_no_docker_group(timers):
    _, out = timers
    assert "SupplementaryGroups" not in (out / "aspm-api.service").read_text()


def test_timers_are_persistent_randomised_and_installable(timers):
    _, out = timers
    for name in UNITS:
        t = (out / f"{name}.timer").read_text()
        assert "Persistent=true" in t and "OnCalendar=" in t and "WantedBy=timers.target" in t
    assert "RandomizedDelaySec" in (out / "aspm-identity-backup.timer").read_text()
    assert "OnCalendar=*:0/5" in (out / "aspm-maintenance-flush.timer").read_text()
    assert "OnCalendar=*-*-*" in (out / "aspm-maintenance-housekeeping.timer").read_text()
    assert "OnCalendar=*-*-*" in (out / "aspm-audit-purge.timer").read_text()


def test_backup_dir_setting_reaches_the_unit(project):
    run_web(project, "init")
    run_web(project, "render-units", "--user", "root", env={"ASPM_BACKUP_DIR": "/srv/aspm-backups"})
    assert "ReadWritePaths=/srv/aspm-backups" in (project / "deploy/systemd/rendered/aspm-identity-backup.service").read_text()


@pytest.mark.skipif(not shutil.which("systemd-analyze"), reason="systemd-analyze not available")
def test_systemd_analyze_accepts_the_timer_units(timers):
    project, out = timers
    for name in UNITS:
        r = subprocess.run(["systemd-analyze", "verify", str(out / f"{name}.service"), str(out / f"{name}.timer")], capture_output=True, text=True)
        bad = [l for l in (r.stdout + r.stderr).splitlines() if l.strip() and "Failed to" in l and "bus" not in l.lower() and "connect" not in l.lower()
               and "docker" not in l.lower()]
        assert not bad, r.stdout + r.stderr


def test_every_execstart_resolves_to_something_that_exists():
    """Each unit's command is followed down to the Python module it runs, and that module (and the sub-command) must exist in backend/."""
    import yaml  # noqa: F401  (kept: conftest guarantees it)
    backend = ROOT / "backend"
    web = (ROOT / "deploy/bin/aspm-web").read_text()
    maint = (ROOT / "deploy/api/maintenance.sh").read_text()
    entry = (ROOT / "deploy/api/entrypoint.sh").read_text()
    checked = 0
    for unit in sorted((ROOT / "deploy/systemd").glob("*.service.in")):
        line = re.search(r"^ExecStart=(.*)$", unit.read_text(), re.M).group(1)
        parts = line.replace("@PROJECT@/", "").split()
        if parts[0] == "deploy/bin/aspm-web":
            assert re.search(rf"^\s*{re.escape(parts[1])}\)|^\s*{re.escape(parts[1])}\s", web, re.M) or f"cmd_{parts[1].replace('-', '_')}()" in web, line
            if parts[1] == "maintenance":
                sub = parts[2]
                mod = re.search(rf"{sub}[^\n]*?module=(aspm_api[\w.]+)|(?:\|\s*)?{sub}\)\s+module=(aspm_api[\w.]+)", maint)
                found = re.findall(r"module=(aspm_api[\w.]+)", maint)
                path_for = {"flush": "aspm_api.identity.maintenance", "housekeeping": "aspm_api.identity.maintenance", "purge": "aspm_api.identity.audit_purge"}[sub]
                assert path_for in found, (sub, found)
                src = (backend / (path_for.replace(".", "/") + ".py"))
                assert src.is_file(), f"{path_for} does not exist in backend/"
                if path_for.endswith("maintenance"):
                    assert f'"{sub}"' in src.read_text(), f"{path_for} has no sub-command {sub}"
                assert f"-m \"$module\"" in maint
        elif parts[0] == "deploy/api/entrypoint.sh":
            app = re.search(r"aspm_api\.[\w.]+:\w+", entry).group(0)
            assert (backend / (app.split(":")[0].replace(".", "/") + ".py")).is_file(), app
            assert f"def {app.split(':')[1]}" in (backend / (app.split(":")[0].replace(".", "/") + ".py")).read_text()
        else:
            raise AssertionError(f"unknown command in {unit.name}: {line}")
        checked += 1
    assert checked == 5
