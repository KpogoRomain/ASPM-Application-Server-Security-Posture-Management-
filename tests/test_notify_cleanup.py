import shutil
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

import aspm.cli as cli
from aspm.cleanup import purge_old_runs
from aspm.config import load_settings
from aspm.notify import Notifier
from aspm.state import connect, insert_run, now_iso
from conftest import TEST_CONFIG, ROOT


class FakeSMTP:
    sent, logins = [], []

    def __init__(self, host, port, timeout=0):
        self.host, self.port = host, port

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self):
        pass

    def login(self, u, p):
        FakeSMTP.logins.append((u, p))

    def send_message(self, msg):
        FakeSMTP.sent.append(msg)


@pytest.fixture
def real_cfg(settings, tmp_path):
    return settings.model_copy(update={"root": tmp_path, "notify": {
        "smtp": {"host": "mail.corp.test", "port": 587, "starttls": True},
        "sender": "aspm@corp.test", "to": ["support@corp.test", "lead@corp.test"]}})


def test_email_sent_once_then_deduped(real_cfg):
    FakeSMTP.sent.clear()
    n = Notifier(real_cfg, smtp_factory=FakeSMTP)
    assert n.configured()
    assert n.send("k1", "Disk full", "details") == "sent"
    assert n.send("k1", "Disk full", "details") == "deduped"
    assert n.send("k2", "Other", "x") == "sent"
    assert n.send("k1", "Disk full", "details", force=True) == "sent"
    assert len(FakeSMTP.sent) == 3
    m = FakeSMTP.sent[0]
    assert m["Subject"] == "[ASPM] Disk full" and "support@corp.test" in m["To"] and "lead@corp.test" in m["To"]
    assert "Disk full" in (real_cfg.data_dir / "alerts.log").read_text()


def test_unconfigured_example_values_only_log(settings, tmp_path):
    s = settings.model_copy(update={"root": tmp_path})              # shipped config uses example.com
    n = Notifier(s, smtp_factory=FakeSMTP)
    assert not n.configured()
    FakeSMTP.sent.clear()
    assert n.send("k", "Subject", "body") == "logged"
    assert FakeSMTP.sent == [] and "Subject" in (s.data_dir / "alerts.log").read_text()


def test_smtp_failure_is_not_recorded_so_it_retries(real_cfg):
    class Broken(FakeSMTP):
        def send_message(self, msg):
            raise OSError("smtp down")
    n = Notifier(real_cfg, smtp_factory=Broken)
    assert n.send("k", "s", "b") == "failed"
    assert Notifier(real_cfg, smtp_factory=FakeSMTP).send("k", "s", "b") == "sent"


def test_smtp_login_from_env(real_cfg, monkeypatch):
    FakeSMTP.logins.clear()
    monkeypatch.setenv("SMTP_USER", "u"); monkeypatch.setenv("SMTP_PASSWORD", "p")
    Notifier(real_cfg, smtp_factory=FakeSMTP).send("kk", "s", "b")
    assert FakeSMTP.logins == [("u", "p")]


# --------------------------------------------------------------------- cleanup
def make_runs(cfg, days_old):
    now = datetime(2026, 10, 26)
    names = []
    for d in days_old:
        name = (now - timedelta(days=d)).strftime("%Y%m%d")
        p = cfg.data_dir / "runs" / name / "app" / "trivy"
        p.mkdir(parents=True); (p / "out.json").write_text("x" * 100)
        names.append(name)
    (cfg.data_dir / "runs" / "notes").mkdir(parents=True)               # foreign folder: untouched
    return now, names


def test_purge_removes_only_old_day_folders(real_cfg):
    now, names = make_runs(real_cfg, [1, 14, 15, 40])
    r = purge_old_runs(real_cfg, now=now)
    assert sorted(r["removed"]) == sorted(names[2:]) and r["kept"] == 2 and not r["failed"]
    assert (real_cfg.data_dir / "runs" / names[1]).exists() and (real_cfg.data_dir / "runs" / "notes").exists()


def test_purge_dry_run_changes_nothing(real_cfg):
    now, names = make_runs(real_cfg, [30])
    r = purge_old_runs(real_cfg, now=now, dry_run=True)
    assert r["removed"] == names and (real_cfg.data_dir / "runs" / names[0]).exists()


def test_purge_falls_back_to_container_for_root_owned_files(real_cfg, monkeypatch):
    now, names = make_runs(real_cfg, [30])
    real_rmtree = shutil.rmtree

    def refuse(path, *a, **k):
        raise PermissionError(13, "Permission denied", str(path))

    class Runner:
        calls = []
        def purge_dir(self, path):
            Runner.calls.append(Path(path).name)
            real_rmtree(path)                                         # the container "succeeds"
            return True

    monkeypatch.setattr(shutil, "rmtree", refuse)
    r = purge_old_runs(real_cfg, runner=Runner(), now=now)
    assert r["removed"] == names and Runner.calls == names and not r["failed"]


def test_purge_reports_failure_when_nothing_can_delete(real_cfg, monkeypatch):
    now, names = make_runs(real_cfg, [30])
    monkeypatch.setattr(shutil, "rmtree", lambda *a, **k: (_ for _ in ()).throw(PermissionError("no")))
    class Runner:
        def purge_dir(self, p): return False
    r = purge_old_runs(real_cfg, runner=Runner(), now=now)
    assert r["failed"] == names and r["removed"] == []


def test_run_history_pruned(real_cfg):
    conn = connect(real_cfg.state_db)
    old = (datetime.now() - timedelta(days=400)).isoformat()
    insert_run(conn, asset="a", tool="t", profile="p", status="success", started=old, finished=old)
    insert_run(conn, asset="a", tool="t", profile="p", status="success", started=now_iso(), finished=now_iso())
    insert_run(conn, asset="a", tool="t", profile="p", status="running", started=old)
    r = purge_old_runs(real_cfg)
    assert r["history_rows"] == 1                                       # old success only, not 'running'
    assert conn.execute("SELECT count(*) FROM runs").fetchone()[0] == 2


# ------------------------------------------------------------------------- CLI
def test_cli_cleanup_notify_and_schedule_due(manifests, tmp_path, monkeypatch):
    from aspm.assets import build_assets, write_assets_json
    from conftest import PTYPES, product
    cfg = tmp_path / "config"; cfg.mkdir()
    (cfg / "aspm.yml").write_text((TEST_CONFIG).read_text())
    (tmp_path / "tools").symlink_to(ROOT / "tools-available")
    s = load_settings(cfg / "aspm.yml")
    write_assets_json(s.assets_file, build_assets([product(1, "demo-webapp", ["kind:app", "scan:trivy"],
        "---aspm---\nimages: [nginx:1.25-alpine]\n---end---")], PTYPES, manifests, s))
    r, base = CliRunner(), ["--config", str(cfg / "aspm.yml")]
    out = r.invoke(cli.app, base + ["schedule", "due"])
    assert out.exit_code == 0 and "demo-webapp" in out.output and "never run" in out.output
    out = r.invoke(cli.app, base + ["schedule", "due", "--only-due"])
    assert "never run" in out.output
    out = r.invoke(cli.app, base + ["cleanup", "--dry-run"])
    assert out.exit_code == 0 and "dry-run" in out.output
    out = r.invoke(cli.app, base + ["notify", "test"])
    assert out.exit_code == 0 and "not configured" in out.output and "logged" in out.output
    monkeypatch.delenv("DOJO_TOKEN", raising=False)
    (s.assets_file).unlink()
    out = r.invoke(cli.app, base + ["daemon", "--once"])               # no token: must alert, not crash
    assert out.exit_code == 0 and "started 0 job(s)" in out.output
    assert "DefectDojo" in (s.data_dir / "alerts.log").read_text()


def test_failure_reason_is_kept_for_the_cli(real_cfg):
    class Down(FakeSMTP):
        def __init__(self, *a, **k):
            raise OSError(101, "Network is unreachable")
    n = Notifier(real_cfg, smtp_factory=Down)
    assert n.send("k", "s", "b") == "failed"
    assert "unreachable" in n.last_error and n.last_error.startswith("OSError")


def test_smtp_connection_reports_every_failed_address_and_prefers_ipv4(monkeypatch):
    import socket
    from aspm.notify import _SMTP
    infos = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2a00::1", 587, 0, 0)),
             (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 587))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: list(infos))
    tried = []

    def refuse(addr, timeout=None, source_address=None):
        tried.append(addr[0])
        raise OSError(111 if addr[0] == "1.2.3.4" else 101,
                      "Connection refused" if addr[0] == "1.2.3.4" else "Network is unreachable")

    monkeypatch.setattr(socket, "create_connection", refuse)
    s = _SMTP.__new__(_SMTP)
    s.source_address = None
    with pytest.raises(OSError) as e:
        s._get_socket("smtp.example.test", 587, 5)
    assert tried == ["1.2.3.4", "2a00::1"]                              # IPv4 first
    assert "1.2.3.4: Connection refused" in str(e.value) and "2a00::1: Network is unreachable" in str(e.value)


def test_smtp_connection_falls_back_to_ipv6_when_ipv4_fails(monkeypatch):
    import socket
    from aspm.notify import _SMTP
    infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 587)),
             (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2a00::1", 587, 0, 0))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: list(infos))

    def connect(addr, timeout=None, source_address=None):
        if addr[0] == "1.2.3.4":
            raise OSError(111, "Connection refused")
        return "SOCKET"
    monkeypatch.setattr(socket, "create_connection", connect)
    s = _SMTP.__new__(_SMTP)
    s.source_address = None
    assert s._get_socket("h", 587, 5) == "SOCKET"


# ------------------------------------------------- smtp_send: ports, TLS mode, factories
def _msg():
    from email.message import EmailMessage
    m = EmailMessage()
    m["Subject"], m["From"], m["To"] = "s", "a@corp.test", "b@corp.test"
    m.set_content("x")
    return m


class Recorder:
    """Stands in for a class used as the SMTP factory."""
    made = []

    def __init__(self, host, port, timeout=0):
        self.host, self.port, self.tls, self.sent = host, port, False, []
        Recorder.made.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self):
        self.tls = True

    def login(self, u, p):
        pass

    def send_message(self, m):
        self.sent.append(m)


def test_port_587_uses_starttls_with_the_ipv4_first_class(monkeypatch):
    from aspm import notify
    Recorder.made.clear()
    monkeypatch.setattr(notify, "_SMTP", Recorder)
    notify.smtp_send({"smtp": {"host": "h", "port": 587}}, _msg())
    assert Recorder.made[0].tls is True and Recorder.made[0].port == 587


def test_port_465_uses_implicit_tls_and_no_starttls(monkeypatch):
    from aspm import notify
    Recorder.made.clear()
    monkeypatch.setattr(notify, "_SMTPSSL", Recorder)
    notify.smtp_send({"smtp": {"host": "h", "port": 465}}, _msg())
    assert Recorder.made[0].tls is False and Recorder.made[0].port == 465


def test_ssl_flag_overrides_the_port_and_starttls_false_is_respected(monkeypatch):
    from aspm import notify
    Recorder.made.clear()
    monkeypatch.setattr(notify, "_SMTPSSL", Recorder)
    notify.smtp_send({"smtp": {"host": "h", "port": 2465, "ssl": True}}, _msg())
    assert len(Recorder.made) == 1 and Recorder.made[0].tls is False
    Recorder.made.clear()
    monkeypatch.setattr(notify, "_SMTP", Recorder)
    notify.smtp_send({"smtp": {"host": "h", "port": 25, "starttls": False}}, _msg())
    assert Recorder.made[0].tls is False


def test_injected_factory_wins_over_the_defaults():
    from aspm.notify import smtp_send
    Recorder.made.clear()
    smtp_send({"smtp": {"host": "h", "port": 465}}, _msg(), Recorder)
    assert len(Recorder.made) == 1 and Recorder.made[0].sent


def test_notifier_can_be_built_and_has_a_24_hour_cooldown(real_cfg):
    """Regression: a merged notify.py once forgot to import timedelta and crashed on construction."""
    from datetime import timedelta
    n = Notifier(real_cfg)
    assert n.cooldown == timedelta(hours=24) and n.last_error is None
