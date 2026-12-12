import importlib.util
import json

import pytest

from conftest import ROOT
from fakes import GvmWorld


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


override = load("deploy/greenbone/make_override.py", "make_override")
probe = load("diagnostics/gvm_probe.py", "gvm_probe")

CONFIG = {"services": {
    "gvmd": {"volumes": [{"type": "volume", "source": "gvmd_socket_vol", "target": "/run/gvmd"},
                         {"type": "volume", "source": "gvmd_data_vol", "target": "/var/lib/gvm"}]},
    "gsa": {"volumes": [{"type": "volume", "source": "gvmd_socket_vol", "target": "/run/gvmd"}]},
    "redis-server": {"volumes": [{"type": "volume", "source": "redis_socket_vol", "target": "/run/redis/"}]},
    "pg-gvm": {}}}


def test_override_lists_exactly_the_services_that_mount_the_socket():
    text = override.build_override(CONFIG, "/tmp/gvm/gvmd")
    assert "  gsa:\n" in text and "  gvmd:\n" in text
    assert "redis-server" not in text and "pg-gvm" not in text
    assert text.count("source: /tmp/gvm/gvmd") == 2 and text.count("target: /run/gvmd") == 2


def test_override_refuses_a_file_that_is_not_greenbone():
    with pytest.raises(SystemExit, match="no service mounts /run/gvmd"):
        override.build_override({"services": {"web": {}}}, "/x")


def test_make_override_end_to_end_with_fake_docker(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "docker-compose.yml").write_text("services: {}")

    class P:
        returncode, stdout, stderr = 0, json.dumps(CONFIG), ""
    assert override.main([], run=lambda *a, **k: P()) == 0
    assert "target: /run/gvmd" in (tmp_path / "docker-compose.override.yml").read_text()


def test_make_override_needs_the_compose_file(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert override.main([]) == 1 and "not found" in capsys.readouterr().out


def test_probe_reports_ready_feed(monkeypatch, capsys):
    w = GvmWorld(nvts=(106541,))
    names = {"scan configs": ["Discovery", "Full and fast"], "port lists": ["All IANA assigned TCP"],
             "scanners": ["OpenVAS Default", "CVE"]}
    cl = w.client()
    cl.version = lambda: "22.7"
    cl.list_names = lambda: names
    monkeypatch.setenv("GVM_USER", "admin"); monkeypatch.setenv("GVM_PASS", "pw")
    assert probe.main([], client_factory=lambda: cl) == 0
    out = capsys.readouterr().out
    assert "[OK] connected to gvmd, GMP/gvmd version 22.7" in out
    assert "[OK  ] scan configs" in out and "feed loaded" in out and "pw" not in out


def test_probe_shows_a_feed_that_is_still_loading_and_missing_names(monkeypatch, capsys):
    w = GvmWorld(nvts=(120,))
    cl = w.client()
    cl.version = lambda: "22.7"
    cl.list_names = lambda: {"scan configs": ["Discovery"], "port lists": [], "scanners": []}
    monkeypatch.setenv("GVM_USER", "admin"); monkeypatch.setenv("GVM_PASS", "pw")
    assert probe.main([], client_factory=lambda: cl) == 0
    out = capsys.readouterr().out
    assert "[MISSING] scan configs: wanted 'Full and fast'" in out and "[WAIT] 'Full and fast' contains 120 NVTs" in out


def test_probe_without_credentials_or_socket(monkeypatch, capsys, tmp_path):
    monkeypatch.delenv("GVM_USER", raising=False); monkeypatch.delenv("GVM_PASS", raising=False)
    assert probe.main([]) == 2
    monkeypatch.setenv("GVM_USER", "a"); monkeypatch.setenv("GVM_PASS", "b")
    assert probe.main(["--socket", str(tmp_path / "none.sock")]) == 1
    assert "does not exist" in capsys.readouterr().out
