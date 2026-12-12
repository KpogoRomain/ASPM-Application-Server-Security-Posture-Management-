"""The self-check command: right verdicts, and nothing but fixed text is printed."""
from __future__ import annotations

import io

import pytest
from fakes import FakeDojo, FakeDT

from aspm_api.adapters import selfcheck as S
from aspm_api.adapters.interfaces import UpstreamUnavailable


def by_name(results):
    return {r.name: r for r in results}


def test_a_well_behaved_dojo_gives_no_mismatch():
    res = S.check_dojo(FakeDojo())
    assert not [r for r in res if r.status in (S.MISMATCH, S.ERROR)], [S.format_line(r) for r in res]
    names = by_name(res)
    assert names["filter test__engagement with a comma list"].status == S.OK
    assert names["filter not_tags (priority buckets)"].status == S.OK
    assert names["filter test__engagement__product"].status == S.OK


def test_a_dojo_that_ignores_filters_is_reported_filter_by_filter():
    res = by_name(S.check_dojo(FakeDojo(ignore_unknown_filters=True)))
    for n in ("filter test__engagement__product", "filter test__engagement", "filter vulnerability_id", "filter title",
              "filter tags"):
        assert res[n].status == S.MISMATCH and "ignored" in res[n].note
    assert res["filter known_exploited"].status in (S.OK, S.MISMATCH)


def test_missing_not_tags_support_is_reported():
    res = by_name(S.check_dojo(FakeDojo(no_not_tags=True)))
    assert res["filter not_tags (priority buckets)"].status == S.MISMATCH
    assert "priority sorting will fail" in res["filter not_tags (priority buckets)"].note


def test_a_rejected_filter_value_counts_as_recognised_and_a_rejected_ordering_as_mismatch():
    class Strict(FakeDojo):
        def get(self, path, **p):
            if p.get("test__engagement") == 0 or p.get("o") == "-epss_score":
                raise UpstreamUnavailable("defectdojo", "error")                  # HTTP 400
            return super().get(path, **p)

    res = by_name(S.check_dojo(Strict()))
    assert res["filter test__engagement"].status == S.OK and "rejected" in res["filter test__engagement"].note
    assert res["ordering epss_score"].status == S.MISMATCH


def test_no_data_means_skipped_not_ok():
    f = FakeDojo()
    f.findings = []
    res = by_name(S.check_dojo(f))
    assert res["filter tags"].status == S.SKIPPED and res["findings list: expected fields"].status == S.SKIPPED


def test_connection_problems_are_errors_not_mismatches():
    class Down(FakeDojo):
        def get(self, path, **p):
            raise UpstreamUnavailable("defectdojo", "timeout")

    res = S.check_dojo(Down())
    assert {r.status for r in res} == {S.ERROR} and all("timeout" in r.note for r in res)
    assert S.exit_code(res) == 2


def test_missing_finding_fields_are_named_by_field_not_by_value():
    f = FakeDojo()
    for row in f.findings:
        row.pop("numerical_severity")
    r = by_name(S.check_dojo(f))["findings list: expected fields"]
    assert r.status == S.MISMATCH and "numerical_severity" in r.note


# ------------------------------------------------------------------ Dependency-Track
def test_a_well_behaved_dt_gives_no_mismatch():
    res = S.check_dt(FakeDT())
    assert not [r for r in res if r.status in (S.MISMATCH, S.ERROR)], [S.format_line(r) for r in res]
    assert by_name(res)["findings: analysis state"].status == S.OK


def test_dt_mismatches_are_reported():
    assert by_name(S.check_dt(FakeDT(ignore_search=True)))["projects: searchText"].status == S.MISMATCH
    assert by_name(S.check_dt(FakeDT(no_metrics=True)))["components: includeMetrics"].status == S.MISMATCH
    class NoHeader(FakeDT):
        def read(self, path, **p):
            body, headers = super().read(path, **p)
            return body, {}
    assert by_name(S.check_dt(NoHeader()))["projects: pageSize + pageNumber and X-Total-Count"].status == S.MISMATCH


def test_dt_without_projects_is_skipped():
    f = FakeDT()
    f.projects = []
    res = by_name(S.check_dt(f))
    assert res["projects: searchText"].status == S.SKIPPED and res["components: includeMetrics"].status == S.SKIPPED


# ------------------------------------------------------------------ output and exit codes
MARKERS = ["SECRET-MARKER", "internal-host-marker", "10.1.2.3", "localhost"]


def poisoned_dojo():
    f = FakeDojo()
    for row in f.findings:
        row["title"] += " SECRET-MARKER internal-host-marker 10.1.2.3"
        row["description"] = "10.1.2.3 internal-host-marker"
    for e in f.engs:
        e["name"] += "-internal-host-marker"
    return f


def test_output_has_no_data_counts_urls_or_secrets(monkeypatch):
    dt = FakeDT()
    for p in dt.projects:
        p["name"] += "-internal-host-marker"
    monkeypatch.setattr(S, "build_clients", lambda s, sec: (poisoned_dojo(), dt, (None, None, "x"), (None, False), []))
    monkeypatch.setattr("aspm.config.load_settings", lambda p: type("S", (), {"secrets_file": "x"})())
    monkeypatch.setattr("aspm.config.Secrets", lambda p: None)
    out = io.StringIO()
    assert S.main([], out=out) == 0
    text = out.getvalue()
    assert "ASPM adapter self-check" in text and "OK" in text
    for m in MARKERS:
        assert m not in text
    assert "http" not in text


def test_exit_code_and_summary_line(monkeypatch):
    monkeypatch.setattr(S, "build_clients", lambda s, sec: (FakeDojo(ignore_unknown_filters=True), None, (None, None, "x"), (None, False), []))
    monkeypatch.setattr("aspm.config.load_settings", lambda p: type("S", (), {"secrets_file": "x"})())
    monkeypatch.setattr("aspm.config.Secrets", lambda p: None)
    out = io.StringIO()
    assert S.main(["--only", "dojo"], out=out) == 1
    assert "MISMATCH" in out.getvalue() and out.getvalue().strip().splitlines()[-1].endswith("ERROR")
    assert S.exit_code([S.Result("a", S.OK), S.Result("b", S.SKIPPED)]) == 0
    assert S.exit_code([S.Result("a", S.ERROR), S.Result("b", S.MISMATCH)]) == 1


def test_missing_config_and_missing_credentials(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ASPM_CONFIG", str(tmp_path / "nope.yml"))
    out = io.StringIO()
    assert S.main([], out=out) == 2 and "config/aspm.yml was not found" in out.getvalue()
    (tmp_path / "config").mkdir()
    cfg = tmp_path / "config" / "aspm.yml"
    cfg.write_text("dojo:\n  url: https://dojo.internal.example\n")
    monkeypatch.delenv("DOJO_TOKEN", raising=False)
    out = io.StringIO()
    code = S.main(["--config", str(cfg)], out=out)
    text = out.getvalue()
    assert code == 2 and "DOJO_TOKEN is not set" in text and "dtrack is not configured" in text
    assert "internal.example" not in text


def test_unexpected_exceptions_print_only_the_type():
    def boom():
        raise ValueError("secret url http://x/?token=abc")
    r = S._run("x", boom)
    assert r.status == S.ERROR and r.note == "unexpected error (ValueError)" and "token" not in r.note


# ------------------------------------------------------------------ Wazuh
from fakes import FakeIndexer, FakeManager, wazuh_docs      # noqa: E402

IDX = "wazuh-states-vulnerabilities-*"


def test_a_well_behaved_wazuh_gives_no_mismatch():
    res = S.check_wazuh(FakeIndexer(), FakeManager(), IDX)
    assert not [r for r in res if r.status in (S.MISMATCH, S.ERROR)], [S.format_line(r) for r in res]
    names = by_name(res)
    assert names["indexer: severity filters"].status == S.OK and names["indexer: agent filters"].status == S.OK
    assert names["manager API: agent fields"].status == S.OK and len(res) == 11


def test_severity_stored_as_text_is_a_mismatch():
    r = by_name(S.check_wazuh(FakeIndexer(text_severity=True), None, IDX))["indexer: severity filters"]
    assert r.status == S.MISMATCH and "keyword" in r.note


def test_manager_that_ignores_the_exclusion_is_a_mismatch():
    r = by_name(S.check_wazuh(None, FakeManager(include_manager=True), IDX))
    assert r["manager API: agent fields"].status == S.MISMATCH and "000" in r["manager API: agent fields"].note


def test_unconfigured_parts_are_skipped_not_failed():
    only_ix = by_name(S.check_wazuh(FakeIndexer(), None, IDX))
    assert only_ix["Wazuh manager API checks"].status == S.SKIPPED and "agents are unavailable" in only_ix[
        "Wazuh manager API checks"].note
    only_api = by_name(S.check_wazuh(None, FakeManager(), IDX))
    assert only_api["Wazuh indexer checks"].status == S.SKIPPED
    assert S.exit_code(list(only_ix.values()) + list(only_api.values())) == 0


def test_no_documents_and_no_agents_are_skipped():
    ix = FakeIndexer()
    ix.docs = []
    mg = FakeManager()
    mg.agents = mg.agents[:1]                                       # only the manager itself
    r = by_name(S.check_wazuh(ix, mg, IDX))
    assert r["indexer: expected fields"].status == S.SKIPPED and r["indexer: severity filters"].status == S.SKIPPED
    assert r["manager API: agent fields"].status == S.SKIPPED and r["manager API: login and agent list"].status == S.OK


def test_result_window_smaller_than_10000_is_reported_as_an_error_of_the_request():
    class Small(FakeIndexer):
        def search(self, index, body):
            if body.get("from", 0) > 100:
                raise UpstreamUnavailable("wazuh", "error")
            return super().search(index, body)
    r = by_name(S.check_wazuh(Small(), None, IDX))["indexer: result window"]
    assert r.status == S.ERROR                                       # the request failed: shown, never hidden


def test_wazuh_connection_problems_are_errors():
    class Down(FakeIndexer):
        def search(self, index, body):
            raise UpstreamUnavailable("wazuh", "unreachable")
    res = S.check_wazuh(Down(), FakeManager(fail=UpstreamUnavailable("wazuh", "unauthorized")), IDX)
    assert {r.status for r in res} == {S.ERROR} and S.exit_code(res) == 2


def test_wazuh_output_has_no_data(monkeypatch):
    ix, mg = FakeIndexer(), FakeManager()
    for d in ix.docs:
        d["agent"]["name"] += "-internal-host-marker"
        d["package"]["name"] = "SECRET-MARKER"
    for a in mg.agents:
        a["name"] += "-internal-host-marker"
        a["ip"] = "10.1.2.3"
    monkeypatch.setattr(S, "build_clients", lambda s, sec: (None, None, (ix, mg, IDX), (None, False), []))
    monkeypatch.setattr("aspm.config.load_settings", lambda p: type("S", (), {"secrets_file": "x"})())
    monkeypatch.setattr("aspm.config.Secrets", lambda p: None)
    out = io.StringIO()
    assert S.main(["--only", "wazuh"], out=out) == 0
    text = out.getvalue()
    assert "indexer: severity filters" in text and "DefectDojo" not in text and "Dependency" not in text
    for m in MARKERS:
        assert m not in text
    assert "http" not in text


def test_wazuh_not_configured_at_all_is_one_skipped_line(monkeypatch):
    monkeypatch.setattr(S, "build_clients", lambda s, sec: (None, None, (None, None, IDX), (None, False), []))
    monkeypatch.setattr("aspm.config.load_settings", lambda p: type("S", (), {"secrets_file": "x"})())
    monkeypatch.setattr("aspm.config.Secrets", lambda p: None)
    out = io.StringIO()
    assert S.main(["--only", "wazuh"], out=out) == 0 and "Wazuh is not configured" in out.getvalue()


# ------------------------------------------------------------------ the write credential
class WriteOK:
    def get(self, path, **p):
        assert path == "/api/v2/products/" and p == {"limit": 1}            # a read probe, nothing else
        return {"count": 1, "results": []}


def test_write_credential_not_configured_is_skipped_with_a_clear_reason():
    r = by_name(S.check_write_credential(None, False))
    assert {x.status for x in r.values()} == {S.SKIPPED} and len(r) == 4
    assert "ASPM_DOJO_WRITE_TOKEN is not set" in r["DefectDojo write credential: configured"].note
    assert S.exit_code(list(r.values())) == 0


def test_write_credential_ok_and_the_role_is_honestly_not_testable():
    r = by_name(S.check_write_credential(WriteOK(), False))
    assert r["DefectDojo write credential: configured"].status == S.OK
    assert r["DefectDojo write credential: separate from the read token"].status == S.OK
    assert r["DefectDojo write credential: accepted"].status == S.OK
    assert r["DefectDojo write credential: may create and edit products"].status == S.SKIPPED
    assert S.exit_code(list(r.values())) == 0


def test_write_token_equal_to_the_read_token_is_a_mismatch_with_exit_code_1():
    r = S.check_write_credential(WriteOK(), True)
    assert by_name(r)["DefectDojo write credential: separate from the read token"].status == S.MISMATCH
    assert S.exit_code(r) == 1


def test_a_rejected_write_credential_is_an_error():
    class Bad:
        def get(self, path, **p):
            raise UpstreamUnavailable("defectdojo", "unauthorized")
    r = by_name(S.check_write_credential(Bad(), False))
    assert r["DefectDojo write credential: accepted"].status == S.ERROR and "unauthorized" in r[
        "DefectDojo write credential: accepted"].note


def test_main_includes_the_write_checks_for_dojo_and_all_and_never_prints_a_token(monkeypatch):
    monkeypatch.setattr(S, "build_clients", lambda s, sec: (FakeDojo(), None, (None, None, "x"), (WriteOK(), False), []))
    monkeypatch.setattr("aspm.config.load_settings", lambda p: type("S", (), {"secrets_file": "x"})())
    monkeypatch.setattr("aspm.config.Secrets", lambda p: None)
    for only in (["--only", "dojo"], []):
        out = io.StringIO()
        assert S.main(only, out=out) == 0
        assert "DefectDojo write credential: accepted" in out.getvalue()
    out = io.StringIO()
    S.main(["--only", "dt"], out=out)
    assert "write credential" not in out.getvalue()


def test_build_clients_detects_equal_tokens_without_printing_them(tmp_path, monkeypatch):
    from aspm.config import Secrets
    from aspm.models import Settings
    monkeypatch.setenv("DOJO_TOKEN", "SAME-TOKEN-VALUE")
    monkeypatch.setenv("ASPM_DOJO_WRITE_TOKEN", "SAME-TOKEN-VALUE")
    st = Settings(dojo={"url": "https://d"}, root=tmp_path)
    dojo, dt, wz, (write, same), problems = S.build_clients(st, Secrets(st.secrets_file))
    assert write is not None and same is True
    monkeypatch.setenv("ASPM_DOJO_WRITE_TOKEN", "OTHER")
    assert S.build_clients(st, Secrets(st.secrets_file))[3][1] is False
    monkeypatch.delenv("ASPM_DOJO_WRITE_TOKEN")
    assert S.build_clients(st, Secrets(st.secrets_file))[3] == (None, False)


def test_one_line_per_check_and_nonzero_exit_on_any_mismatch(monkeypatch):
    monkeypatch.setattr(S, "build_clients", lambda s, sec: (FakeDojo(ignore_unknown_filters=True), FakeDT(ignore_search=True),
                                                            (FakeIndexer(text_severity=True), FakeManager(include_manager=True), IDX),
                                                            (WriteOK(), True), []))
    monkeypatch.setattr("aspm.config.load_settings", lambda p: type("S", (), {"secrets_file": "x"})())
    monkeypatch.setattr("aspm.config.Secrets", lambda p: None)
    out = io.StringIO()
    assert S.main([], out=out) == 1
    lines = [l for l in out.getvalue().splitlines() if l.startswith("[")]
    assert len(lines) == len(S.check_dojo(FakeDojo())) + 4 + len(S.check_dt(FakeDT())) + 11
    assert all(l[1:9].strip() in ("OK", "MISMATCH", "SKIPPED", "ERROR") and "] " in l for l in lines)
    assert sum(1 for l in lines if l.startswith("[MISMATCH")) >= 6
