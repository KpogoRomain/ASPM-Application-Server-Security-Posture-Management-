"""get_services(orchestrator_settings): what WP1 receives."""
from __future__ import annotations

import dataclasses
import json
import logging

import pytest
from aspm.models import Settings

import aspm_api.adapters as A
from aspm_api.adapters.interfaces import FindingFilters, FindingsService, HealthService, UpstreamUnavailable


@pytest.fixture
def security(monkeypatch):
    """A stand-in for WP3's aspm_api.security, so these tests behave the same with or without WP3 installed."""
    import sys
    import types
    calls = []
    mod = types.ModuleType("aspm_api.security")
    mod.audit_record = lambda *a, **k: calls.append((a, k))
    monkeypatch.setitem(sys.modules, "aspm_api.security", mod)
    return calls


def settings(tmp_path):
    return Settings(dojo={"url": "https://dojo.internal.example"}, root=tmp_path)


def test_no_settings_gives_an_empty_frozen_services():
    s = A.get_services(None)
    assert s == A.Services() and all(getattr(s, f.name) is None for f in dataclasses.fields(s))
    with pytest.raises(dataclasses.FrozenInstanceError):
        s.findings = object()
    assert {f.name for f in dataclasses.fields(s)} == {"findings", "dependencies", "monitoring", "health", "asset_write"}


def test_all_services_are_provided(tmp_path, monkeypatch, security):
    monkeypatch.setenv("DOJO_TOKEN", "x")
    s = A.get_services(settings(tmp_path))
    assert isinstance(s.findings, FindingsService) and isinstance(s.health, HealthService)
    assert s.dependencies is not None and s.monitoring is not None and s.asset_write is not None


def test_without_the_token_the_services_exist_and_answer_not_configured(tmp_path, monkeypatch, caplog):
    monkeypatch.delenv("DOJO_TOKEN", raising=False)
    with caplog.at_level(logging.WARNING):
        s = A.get_services(settings(tmp_path))
    assert "DOJO_TOKEN is not set" in caplog.text
    with pytest.raises(UpstreamUnavailable) as e:
        s.findings.list(FindingFilters())
    assert e.value.reason == "not_configured"
    d = {i.id: i for i in s.health.check_all()}
    assert d["defectdojo"].status == "fail" and d["defectdojo"].detail == "DOJO_TOKEN is not set"


def test_token_is_read_from_the_credentials_file_when_not_in_the_environment(tmp_path, monkeypatch):
    monkeypatch.delenv("DOJO_TOKEN", raising=False)
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets" / "credentials.yml").write_text("secrets:\n  DOJO_TOKEN: from-file\n")
    s = A.get_services(settings(tmp_path))
    assert s.findings._c.s.headers["Authorization"] == "Token from-file"          # a ReadDojoClient, not a stub
    assert type(s.findings._c).__name__ == "ReadDojoClient"


def test_services_hold_a_read_only_client_and_the_token_never_appears_in_reprs(tmp_path, monkeypatch):
    monkeypatch.setenv("DOJO_TOKEN", "SUPER-SECRET")
    s = A.get_services(settings(tmp_path))
    assert "SUPER-SECRET" not in repr(s) + repr(s.findings) + repr(s.health)
    with pytest.raises(RuntimeError):
        s.findings._c.post_json("/x", {})


def test_public_url_setting_reaches_source_url(tmp_path, monkeypatch):
    monkeypatch.setenv("DOJO_TOKEN", "x")
    monkeypatch.setenv("ASPM_DOJO_PUBLIC_URL", "https://dojo.example.org/")
    assert A.get_services(settings(tmp_path)).findings._public_url == "https://dojo.example.org"
    monkeypatch.setenv("ASPM_DOJO_PUBLIC_URL", "http://localhost:8080?x")
    assert A.get_services(settings(tmp_path)).findings._public_url is None


def test_asset_names_come_from_the_orchestrator_cache_file_read_only(tmp_path):
    s = settings(tmp_path)
    assert A._asset_names(s) == {}                                              # no file yet
    (tmp_path / "data").mkdir()
    a = {"id": 5, "name": "aspm-server", "product_type": "x", "kind": "server", "criticality": "high",
         "criticality_weight": 4}
    s.assets_file.write_text(json.dumps({"generated_at": "now", "assets": [a]}))
    before = s.assets_file.read_text()
    assert A._asset_names(s) == {5: "aspm-server"}
    assert s.assets_file.read_text() == before


def test_importing_the_package_does_not_import_the_orchestrator():
    import subprocess
    import sys
    code = "import sys; sys.path.insert(0, '.'); import aspm_api.adapters, aspm_api.adapters.interfaces; " \
           "print('aspm' in sys.modules)"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                         cwd=str(__import__('pathlib').Path(__file__).resolve().parents[3]),
                         env={"PATH": "/usr/bin:/bin"})
    assert out.stdout.strip() == "False", out.stderr


def test_dependencies_not_configured_answers_not_configured(tmp_path, monkeypatch):
    monkeypatch.setenv("DOJO_TOKEN", "x")
    s = A.get_services(settings(tmp_path))                               # no dtrack block
    assert type(s.dependencies._c).__name__ == "MissingDTClient"
    with pytest.raises(UpstreamUnavailable) as e:
        s.dependencies.projects()
    assert (e.value.source, e.value.reason) == ("dependency_track", "not_configured")


def test_dependencies_with_url_and_key_use_the_read_only_dt_client(tmp_path, monkeypatch):
    monkeypatch.setenv("DOJO_TOKEN", "x")
    monkeypatch.setenv("DT_TOKEN", "DT-SECRET")
    monkeypatch.setenv("ASPM_DT_PUBLIC_URL", "https://dt.example.org/")
    st = Settings(dojo={"url": "https://dojo.internal.example"}, root=tmp_path,
                  dtrack={"url": "https://dt.internal.example", "verify_tls": False})
    s = A.get_services(st)
    c = s.dependencies._c
    assert type(c).__name__ == "ReadDTrackClient" and c.s.headers["X-Api-Key"] == "DT-SECRET" and c.s.verify is False
    assert s.dependencies._public_url == "https://dt.example.org"
    assert "DT-SECRET" not in repr(s) + repr(s.dependencies)
    with pytest.raises(RuntimeError):
        c.upload_bom("a", "b", "/tmp/x")


def test_dt_url_without_a_key_is_reported_not_configured(tmp_path, monkeypatch):
    monkeypatch.delenv("DT_TOKEN", raising=False)
    monkeypatch.setenv("DOJO_TOKEN", "x")
    st = Settings(dojo={"url": "https://d"}, root=tmp_path, dtrack={"url": "https://dt.internal.example"})
    with pytest.raises(UpstreamUnavailable) as e:
        A.get_services(st).dependencies.components("7e02e552-4762-422a-a3a5-c85cc32619f2")
    assert e.value.reason == "not_configured"


def test_known_assets_for_projects_come_from_the_asset_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("DOJO_TOKEN", "x")
    st = settings(tmp_path)
    (tmp_path / "data").mkdir()
    a = {"id": 5, "name": "demo-webapp", "product_type": "x", "kind": "app", "criticality": "high", "criticality_weight": 4}
    st.assets_file.write_text(json.dumps({"generated_at": "now", "assets": [a]}))
    assert A.get_services(st).dependencies._known() == {"demo-webapp"}


def test_monitoring_without_wazuh_settings_answers_not_configured(tmp_path, monkeypatch):
    for n in ("WAZUH_INDEXER_URL", "WAZUH_USER", "WAZUH_PASS", "WAZUH_API_URL", "WAZUH_API_USER", "WAZUH_API_PASS"):
        monkeypatch.delenv(n, raising=False)
    monkeypatch.setenv("DOJO_TOKEN", "x")
    m = A.get_services(settings(tmp_path)).monitoring
    assert type(m._ix).__name__ == "MissingWazuhClient" and type(m._mgr).__name__ == "MissingWazuhClient"
    for call in (m.summary, m.agents, m.vulnerabilities):
        with pytest.raises(UpstreamUnavailable) as e:
            call()
        assert (e.value.source, e.value.reason) == ("wazuh", "not_configured")


def test_monitoring_uses_the_orchestrators_variable_names_plus_the_api_ones(tmp_path, monkeypatch):
    monkeypatch.setenv("DOJO_TOKEN", "x")
    monkeypatch.setenv("WAZUH_INDEXER_URL", "https://idx.internal.example:9200")
    monkeypatch.setenv("WAZUH_USER", "reader")
    monkeypatch.setenv("WAZUH_PASS", "IDX-SECRET")
    monkeypatch.setenv("WAZUH_API_URL", "https://mgr.internal.example:55000")
    monkeypatch.setenv("WAZUH_API_USER", "api")
    monkeypatch.setenv("WAZUH_API_PASS", "API-SECRET")
    s = A.get_services(settings(tmp_path))
    m = s.monitoring
    assert type(m._ix).__name__ == "ReadWazuhIndexer" and m._ix.s.auth == ("reader", "IDX-SECRET")
    assert type(m._mgr).__name__ == "ReadWazuhManagerAPI" and m._index == "wazuh-states-vulnerabilities-*"
    assert "SECRET" not in repr(s) + repr(m)


def test_only_the_indexer_configured_leaves_agents_unavailable(tmp_path, monkeypatch):
    for n in ("WAZUH_API_URL", "WAZUH_API_USER", "WAZUH_API_PASS"):
        monkeypatch.delenv(n, raising=False)
    monkeypatch.setenv("DOJO_TOKEN", "x")
    monkeypatch.setenv("WAZUH_INDEXER_URL", "https://idx")
    monkeypatch.setenv("WAZUH_USER", "u")
    monkeypatch.setenv("WAZUH_PASS", "p")
    m = A.get_services(settings(tmp_path)).monitoring
    assert type(m._ix).__name__ == "ReadWazuhIndexer" and type(m._mgr).__name__ == "MissingWazuhClient"
    with pytest.raises(UpstreamUnavailable) as e:
        m.agents()
    assert e.value.reason == "not_configured"


def test_wazuh_index_comes_from_the_wazuh_settings_block(tmp_path, monkeypatch):
    monkeypatch.setenv("DOJO_TOKEN", "x")
    st = Settings(dojo={"url": "https://d"}, root=tmp_path, wazuh={"index": "my-states-*"})
    assert A.get_services(st).monitoring._index == "my-states-*"


# ------------------------------------------------------------------ step D: asset writes
def _write_env(monkeypatch, read="READ-TOKEN", write=None):
    monkeypatch.delenv("DOJO_TOKEN", raising=False)
    monkeypatch.delenv("ASPM_DOJO_WRITE_TOKEN", raising=False)
    if read:
        monkeypatch.setenv("DOJO_TOKEN", read)
    if write:
        monkeypatch.setenv("ASPM_DOJO_WRITE_TOKEN", write)


def test_asset_write_uses_the_separate_write_token(tmp_path, monkeypatch, security):
    _write_env(monkeypatch, read="READ-TOKEN", write="WRITE-TOKEN")
    s = A.get_services(settings(tmp_path))
    w = s.asset_write._c
    assert type(w).__name__ == "WriteDojoClient" and w.s.headers["Authorization"] == "Token WRITE-TOKEN"
    assert s.findings._c.s.headers["Authorization"] == "Token READ-TOKEN"
    assert "WRITE-TOKEN" not in repr(s) + repr(s.asset_write) and "READ-TOKEN" not in repr(s.asset_write)


def test_the_read_token_is_never_used_for_writes(tmp_path, monkeypatch, security):
    _write_env(monkeypatch, read="READ-TOKEN", write=None)
    s = A.get_services(settings(tmp_path))
    assert type(s.asset_write._c).__name__ == "MissingCredentialClient"
    with pytest.raises(UpstreamUnavailable) as e:
        s.asset_write.pause("anything")
    assert (e.value.source, e.value.reason) == ("defectdojo", "not_configured")
    assert [c[0][3] for c in security] == ["failure"]                          # even this attempt is audited


def test_the_write_token_is_not_used_for_reads(tmp_path, monkeypatch, security):
    _write_env(monkeypatch, read=None, write="WRITE-TOKEN")
    s = A.get_services(settings(tmp_path))
    assert type(s.findings._c).__name__ == "MissingCredentialClient"


def test_without_audit_record_there_are_no_writes(tmp_path, monkeypatch, caplog):
    import sys
    monkeypatch.setitem(sys.modules, "aspm_api.security", None)                # importing it raises ImportError
    _write_env(monkeypatch, write="WRITE-TOKEN")
    with caplog.at_level(logging.WARNING):
        s = A.get_services(settings(tmp_path))
    assert s.asset_write is None and "asset writes are switched off" in caplog.text
    assert s.findings is not None and s.health is not None                     # the rest is unaffected


def test_the_audit_function_is_wp3s_and_is_called_with_its_signature(tmp_path, monkeypatch, security):
    _write_env(monkeypatch, write=None)                                        # no token: no network call in a unit test
    s = A.get_services(settings(tmp_path))
    with pytest.raises(UpstreamUnavailable):
        s.asset_write.resume("x")
    (args, kwargs), = security
    assert args == ("asset.resume", "asset", "x", "failure", {"reason": "upstream_not_configured"}) and kwargs == {}


def test_manifests_are_read_from_the_tools_folder_on_every_call(tmp_path, monkeypatch, security):
    _write_env(monkeypatch, write="WRITE-TOKEN")
    s = A.get_services(settings(tmp_path))
    assert s.asset_write._manifests() == {}                                     # empty tools folder: nothing enabled
