"""Step D: asset writes, on the owner's real aspm-server product plus clearly synthetic assets."""
from __future__ import annotations

import json
import pathlib
import tempfile

import pytest
import requests
import yaml
from aspm.models import Settings
from fakes import Audit, FakeWriteDojo, manifests

from aspm_api.adapters import asset_write as W
from aspm_api.adapters.dojo_client import MissingCredentialClient, ReadDojoClient, WriteDojoClient
from aspm_api.adapters.interfaces import (AlreadyExists, AssetCreate, AssetScanTags, AssetUpdate, NotFound,
                                          UpstreamUnavailable, ValidationFailed)

SECRET = "WRITE-SECRET-123"


def make(fake=None, audit=None, tools=None):
    fake = fake or FakeWriteDojo()
    audit = audit or Audit()
    settings = Settings(dojo={"url": "https://dojo.internal.example"}, root=pathlib.Path(tempfile.mkdtemp()))
    return W.DojoAssetWriteService(fake, settings, lambda: tools or manifests(), audit), fake, audit


def block(product):
    text = product["description"]
    return yaml.safe_load(text.split("---aspm---")[1].split("---end---")[0])


def prod(fake, name):
    return next(p for p in fake.prods if p["name"] == name)


def last(audit):
    return audit.calls[-1]


NEW = dict(name="shop-front", kind="app", criticality="high", prod_url="https://shop.example.org", scans=["nuclei"])


# ------------------------------------------------------------------ create
def test_create_writes_one_product_and_returns_the_contract_asset():
    svc, fake, audit = make()
    a = svc.create(AssetCreate(**NEW))
    assert [w[0] for w in fake.writes] == ["POST"]
    payload = fake.writes[0][2]
    assert payload["name"] == "shop-front" and payload["prod_type"] == 1 and payload["business_criticality"] == "high"
    assert payload["tags"] == ["kind:app", "scan:nuclei"] and block({"description": payload["description"]}) == {
        "prod_url": "https://shop.example.org"}
    assert (a.id, a.external_id, a.type, a.kind, a.criticality, a.status) == ("shop-front", "104", "application", "app",
                                                                               "high", "active")
    assert [(s.tool, s.profile, s.environment, s.every) for s in a.schedule] == [("nuclei", "passive", "production", "3d")]
    assert a.environments == ["production"] and a.last_scan_at is None and a.next_scan_at is None and a.synced_at is None
    assert audit.calls == [dict(action="asset.create", resource_type="asset", resource_id="shop-front", outcome="success",
                                metadata={"kind": "app", "criticality": "high", "fields": ["prod_url", "scans"]})]


def test_create_server_uses_the_infrastructure_type_and_a_known_server_link():
    svc, fake, _ = make()
    a = svc.create(AssetCreate(name="db-1", kind="server", criticality="very low", hosts=["10.0.0.9"]))
    assert fake.writes[0][2]["prod_type"] == 2 and a.type == "server" and a.product_type == "Infrastructure"
    svc.create(AssetCreate(name="web-1", kind="app", criticality="low", servers=["aspm-server"]))
    with pytest.raises(ValidationFailed) as e:
        svc.create(AssetCreate(name="web-2", kind="app", criticality="low", servers=["nope"]))
    assert e.value.details[0].field == "servers"


@pytest.mark.parametrize("kw,field", [
    (dict(name="Bad Name"), "name"), (dict(prod_url="ftp://x"), "prod_url"), (dict(repo="nope"), "repo"),
    (dict(images=["bad image!"]), "images"), (dict(hosts=["not a host"]), "hosts"), (dict(wazuh_agent="a b"), "wazuh_agent"),
    (dict(scans=["zap"]), "scans"), (dict(scans=["scan:nuclei"]), "scans")])
def test_create_validation_errors_name_the_field_and_write_nothing(kw, field):
    svc, fake, audit = make()
    with pytest.raises(ValidationFailed) as e:
        svc.create(AssetCreate(**{**NEW, **kw}))
    assert field in [d.field for d in e.value.details]
    assert fake.writes == [] and last(audit)["outcome"] == "failure" and last(audit)["metadata"]["reason"] == "validation"
    assert field in last(audit)["metadata"]["fields"]


def test_create_duplicate_is_a_conflict():
    svc, fake, audit = make()
    with pytest.raises(AlreadyExists):
        svc.create(AssetCreate(**{**NEW, "name": "billing-portal"}))
    assert fake.writes == [] and last(audit)["metadata"]["reason"] == "conflict"


def test_create_refuses_what_the_scheduler_would_flag_as_an_error():
    svc, fake, _ = make()
    with pytest.raises(ValidationFailed) as e:
        svc.create(AssetCreate(name="no-target", kind="app", criticality="low", scans=["nuclei"]))
    assert "nothing can be scanned" in e.value.details[0].reason and fake.writes == []


def test_a_concurrent_create_that_wins_the_name_is_reported_as_a_conflict():
    svc, fake, _ = make()
    fake.fail_write = UpstreamUnavailable("defectdojo", "error")                     # Dojo answers 400 on the duplicate
    fake.prods.append({"id": 55, "name": "shop-front", "prod_type": 1, "business_criticality": "low", "tags": [], "description": ""})
    # the product appears between our check and our write: simulate by hiding it from the first snapshot
    real_products, calls = fake.products, []

    def products():
        calls.append(1)
        return [p for p in real_products() if p["name"] != "shop-front"] if len(calls) == 1 else real_products()
    fake.products = products
    with pytest.raises(AlreadyExists):
        svc.create(AssetCreate(**NEW))


def test_a_failed_write_leaves_everything_unchanged_and_hides_upstream_text():
    for reason in ("timeout", "unreachable", "unauthorized", "forbidden", "malformed", "error"):
        svc, fake, audit = make(FakeWriteDojo(fail_write=UpstreamUnavailable("defectdojo", reason)))
        before = json.dumps(fake.prods, sort_keys=True)
        with pytest.raises(UpstreamUnavailable) as e:
            svc.create(AssetCreate(**NEW))
        assert (e.value.source, e.value.reason) == ("defectdojo", reason)
        assert json.dumps(fake.prods, sort_keys=True) == before and fake.writes == []
        assert last(audit)["outcome"] == "failure" and last(audit)["metadata"]["reason"] == f"upstream_{reason}"


def test_missing_product_type_is_an_upstream_error_without_text():
    svc, fake, audit = make(FakeWriteDojo(vanish_type=True))
    with pytest.raises(UpstreamUnavailable) as e:
        svc.create(AssetCreate(**NEW))
    assert "secret-host" not in str(e.value) and e.value.reason == "error" and fake.writes == []


def test_without_the_write_token_every_write_says_not_configured():
    settings = Settings(dojo={"url": "https://d"}, root=pathlib.Path(tempfile.mkdtemp()))
    audit = Audit()
    svc = W.DojoAssetWriteService(MissingCredentialClient(), settings, manifests, audit)
    for call in (lambda: svc.create(AssetCreate(**NEW)), lambda: svc.pause("billing-portal"),
                 lambda: svc.update("billing-portal", AssetUpdate(criticality="low")),
                 lambda: svc.set_scans("billing-portal", AssetScanTags(add=["trivy"]))):
        with pytest.raises(UpstreamUnavailable) as e:
            call()
        assert e.value.reason == "not_configured"
    assert {c["metadata"]["reason"] for c in audit.calls} == {"upstream_not_configured"} and len(audit.calls) == 4


# ------------------------------------------------------------------ update
def test_update_changes_the_block_and_criticality_in_one_patch_and_keeps_the_text():
    svc, fake, audit = make()
    a = svc.update("billing-portal", AssetUpdate(prod_url="https://new.example.org", criticality="very high",
                                                 add_images=["acme/web:1.2"], cadence={"nuclei": "12h"}))
    assert [w[0] for w in fake.writes] == ["PATCH"] and fake.writes[0][1] == 7
    p = prod(fake, "billing-portal")
    assert p["description"].startswith("Billing portal.\n\n---aspm---") and p["business_criticality"] == "very high"
    assert block(p) == {"prod_url": "https://new.example.org", "repo": "https://github.com/acme/billing",
                        "images": ["acme/web:1.2"], "cadence_override": {"nuclei": "12h"}}
    assert a.criticality == "very high" and a.criticality_weight == 5 and a.schedule[0].every == "12h"
    assert a.targets.images == ["acme/web:1.2"] and a.targets.prod_url == "https://new.example.org"
    assert last(audit)["action"] == "asset.update" and last(audit)["metadata"] == {
        "fields": ["add_images", "cadence", "criticality", "prod_url"]}


def test_update_removes_values_and_cadence_overrides():
    svc, fake, _ = make()
    svc.update("billing-portal", AssetUpdate(cadence={"nuclei": "2d"}))
    a = svc.update("billing-portal", AssetUpdate(cadence={"nuclei": None}, repo=""))
    assert "cadence_override" not in block(prod(fake, "billing-portal")) and "repo" not in block(prod(fake, "billing-portal"))
    assert a.schedule[0].every == "3d" and a.targets.repo is None
    svc.update("billing-portal", AssetUpdate(add_images=["a/b:1", "a/c:2"]))
    a = svc.update("billing-portal", AssetUpdate(remove_images=["a/b:1"]))
    assert a.targets.images == ["a/c:2"]


@pytest.mark.parametrize("bad", ["7w", "30s", "0d", "0m", "7", "d", "", "1.5h", "-1d", " 7d", "07d x", "5D", "07d", "00m",
                                 "1000000d", "1234567h", "9999999999m"])
def test_cadence_must_be_a_whole_number_then_m_h_or_d(bad):
    svc, fake, audit = make()
    with pytest.raises(ValidationFailed) as e:
        svc.update("billing-portal", AssetUpdate(cadence={"nuclei": bad}))
    assert e.value.details[0].field == "cadence" and fake.writes == []
    assert last(audit)["metadata"]["reason"] == "validation"


@pytest.mark.parametrize("good", ["30m", "12h", "7d", "1m", "100d", "999999d", "100000h", "10m"])
def test_good_cadences_are_accepted(good):
    svc, _, _ = make()
    assert svc.update("billing-portal", AssetUpdate(cadence={"nuclei": good})).schedule[0].every == good


def test_cadence_for_a_tool_that_is_not_enabled_is_refused_but_can_be_removed():
    svc, fake, _ = make()
    with pytest.raises(ValidationFailed) as e:
        svc.update("billing-portal", AssetUpdate(cadence={"zap": "7d"}))
    assert "not an enabled scan tool" in e.value.details[0].reason
    svc.update("billing-portal", AssetUpdate(cadence={"zap": None}))                  # nothing to remove: a no-op


def test_set_cadence_is_an_update():
    svc, fake, audit = make()
    a = svc.set_cadence("billing-portal", "nuclei", "6h")
    assert a.schedule[0].every == "6h" and last(audit)["action"] == "asset.update"
    assert svc.set_cadence("billing-portal", "nuclei", None).schedule[0].every == "3d"


def test_update_validation_unknown_asset_and_broken_block():
    svc, fake, audit = make()
    for body, field in ((AssetUpdate(criticality="none"), "criticality"), (AssetUpdate(criticality="urgent"), "criticality"),
                        (AssetUpdate(prod_url="ftp://x"), "prod_url"), (AssetUpdate(add_hosts=["bad host"]), "hosts"),
                        (AssetUpdate(add_servers=["nope"]), "servers"), (AssetUpdate(repo_ref="bad ref"), "repo_ref")):
        with pytest.raises(ValidationFailed) as e:
            svc.update("billing-portal", body)
        assert field in [d.field for d in e.value.details]
    assert fake.writes == []
    with pytest.raises(NotFound):
        svc.update("ghost", AssetUpdate(criticality="low"))
    assert last(audit)["metadata"]["reason"] == "not_found"
    prod(fake, "billing-portal")["description"] = "x\n---aspm---\nprod_url: [unclosed\n---end---"
    with pytest.raises(ValidationFailed) as e:
        svc.update("billing-portal", AssetUpdate(criticality="low"))
    assert "broken" in e.value.details[0].reason and fake.writes == []


def test_a_no_op_update_writes_nothing_but_is_still_audited():
    svc, fake, audit = make()
    a = svc.update("billing-portal", AssetUpdate(criticality="medium", prod_url="https://billing.example.org"))
    assert fake.writes == [] and a.name == "billing-portal" and last(audit)["outcome"] == "success"


def test_an_edit_that_introduces_a_scheduler_error_is_refused():
    svc, fake, _ = make()
    with pytest.raises(ValidationFailed) as e:
        svc.update("billing-portal", AssetUpdate(prod_url=""))                       # nuclei would have nothing to scan
    assert "nothing can be scanned" in e.value.details[0].reason and fake.writes == []


def test_a_broken_asset_can_be_repaired_step_by_step():
    svc, fake, _ = make()
    a = svc.update("broken-one", AssetUpdate(criticality="high"))                     # errors unchanged: allowed
    assert a.status == "invalid" and a.criticality == "high" and len(fake.writes) == 1
    a = svc.update("broken-one", AssetUpdate(prod_url="https://fixed.example.org"))    # the edit that fixes it
    assert a.status == "active" and a.errors == []


def test_update_keeps_authorization_and_tool_blocks_it_does_not_manage():
    svc, fake, _ = make()
    a = svc.update("zap-app", AssetUpdate(criticality="low", cadence={"nuclei": "9h"}))
    b = block(prod(fake, "zap-app"))
    assert b["authorization"] == {"ref": "DOC-1", "expires": "2027-01-31"} and b["zap"] == {"exclude": ["/logout"]}
    assert a.authorization.ref == "DOC-1" and str(a.authorization.expires) == "2027-01-31"


def test_a_failed_patch_leaves_the_asset_unchanged():
    svc, fake, audit = make(FakeWriteDojo(fail_write=UpstreamUnavailable("defectdojo", "timeout")))
    before = json.dumps(fake.prods, sort_keys=True)
    with pytest.raises(UpstreamUnavailable):
        svc.update("billing-portal", AssetUpdate(criticality="low"))
    with pytest.raises(UpstreamUnavailable):
        svc.pause("billing-portal")
    assert json.dumps(fake.prods, sort_keys=True) == before
    assert [c["outcome"] for c in audit.calls] == ["failure", "failure"]


# ------------------------------------------------------------------ scan tags
def test_scan_tag_add_remove_and_validation():
    svc, fake, audit = make()
    svc.update("billing-portal", AssetUpdate(add_images=["acme/web:1"]))
    fake.writes.clear()
    a = svc.set_scans("billing-portal", AssetScanTags(add=["trivy"]))
    assert fake.writes == [("PATCH", 7, {"tags": ["kind:app", "scan:nuclei", "scan:trivy"]})]
    assert {s.tool for s in a.schedule} == {"nuclei", "trivy"} and a.status == "active"
    assert last(audit) == dict(action="asset.scans.update", resource_type="asset", resource_id="billing-portal",
                               outcome="success", metadata={"added": ["trivy"], "removed": []})
    a = svc.set_scans("billing-portal", AssetScanTags(remove=["nuclei"]))
    assert prod(fake, "billing-portal")["tags"] == ["kind:app", "scan:trivy"] and {s.tool for s in a.schedule} == {"trivy"}
    assert last(audit)["metadata"] == {"added": [], "removed": ["nuclei"]}


@pytest.mark.parametrize("body", [AssetScanTags(add=["scan:trivy"]), AssetScanTags(add=["zap"]), AssetScanTags(add=["off"]),
                                  AssetScanTags(remove=["scan:nuclei"]), AssetScanTags(add=["trivy"], remove=["trivy"]),
                                  AssetScanTags(add=["Bad Tool"])])
def test_scan_tag_validation_errors(body):
    svc, fake, audit = make()
    with pytest.raises(ValidationFailed):
        svc.set_scans("billing-portal", body)
    assert fake.writes == [] and last(audit)["metadata"]["reason"] == "validation"


def test_a_scan_tool_with_nothing_to_scan_is_refused_and_no_ops_do_not_write():
    svc, fake, _ = make()
    with pytest.raises(ValidationFailed) as e:                                       # trivy needs images; none are set
        svc.set_scans("billing-portal", AssetScanTags(add=["trivy"]))
    assert "nothing can be scanned" in e.value.details[0].reason
    svc.set_scans("billing-portal", AssetScanTags(add=["nuclei"]))                    # already set
    svc.set_scans("billing-portal", AssetScanTags(remove=["trivy"]))                  # was not set
    assert fake.writes == []
    with pytest.raises(NotFound):
        svc.set_scans("ghost", AssetScanTags(add=["nuclei"]))


# ------------------------------------------------------------------ pause / resume
def test_pause_and_resume_toggle_scan_off_with_one_patch_each():
    svc, fake, audit = make()
    a = svc.pause("billing-portal")
    assert a.status == "paused" and a.schedule == [] and "scan:off" in prod(fake, "billing-portal")["tags"]
    assert last(audit) == dict(action="asset.pause", resource_type="asset", resource_id="billing-portal",
                               outcome="success", metadata={})
    n = len(fake.writes)
    assert svc.pause("billing-portal").status == "paused" and len(fake.writes) == n          # already paused
    a = svc.resume("billing-portal")
    assert a.status == "active" and "scan:off" not in prod(fake, "billing-portal")["tags"] and a.schedule
    assert last(audit)["action"] == "asset.resume"
    assert svc.resume("billing-portal").status == "active" and len(fake.writes) == n + 1


def test_pausing_works_on_an_invalid_asset_and_unknown_assets_are_not_found():
    svc, fake, audit = make()
    # the orchestrator skips validation for a paused asset, so a broken asset reads "paused" once paused
    assert svc.pause("broken-one").status == "paused"
    assert "scan:off" in prod(fake, "broken-one")["tags"]
    assert svc.resume("broken-one").status == "invalid"                              # and shows its errors again
    for call in (svc.pause, svc.resume):
        with pytest.raises(NotFound):
            call("ghost")
    assert last(audit)["metadata"]["reason"] == "not_found"


# ------------------------------------------------------------------ audit rules
def test_a_lost_audit_row_after_a_successful_write_is_never_silent():
    svc, fake, _ = make(audit=Audit(fail=True))
    with pytest.raises(RuntimeError, match="audit store down"):
        svc.pause("billing-portal")
    assert "scan:off" in prod(fake, "billing-portal")["tags"]                         # the write happened; the error says so


def test_a_lost_audit_row_after_a_failure_does_not_hide_the_real_error():
    svc, _, _ = make(audit=Audit(fail=True))
    with pytest.raises(NotFound):
        svc.pause("ghost")
    with pytest.raises(ValidationFailed):
        svc.update("billing-portal", AssetUpdate(criticality="none"))


def test_audit_metadata_never_holds_values_secrets_or_bodies():
    svc, fake, audit = make()
    svc.create(AssetCreate(**{**NEW, "repo": "https://github.com/acme/secret-repo", "wazuh_agent": "agent-xyz"}))
    svc.update("billing-portal", AssetUpdate(prod_url="https://tok-123.example.org/path?k=v", repo_ref="feature/x"))
    for c in audit.calls:
        text = json.dumps(c)
        for forbidden in ("https://", "secret-repo", "agent-xyz", "tok-123", "feature/x", "token", SECRET):
            assert forbidden not in text
        assert c["resource_type"] == "asset" and c["outcome"] in ("success", "failure")


def test_writes_are_serialised_in_one_process():
    import threading
    svc, fake, _ = make()
    order = []
    orig = fake.update_product

    def slow(pid, body):
        order.append("start")
        import time
        time.sleep(0.05)
        r = orig(pid, body)
        order.append("end")
        return r
    fake.update_product = slow
    ts = [threading.Thread(target=svc.pause, args=(n,)) for n in ("billing-portal", "zap-app")]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert order == ["start", "end", "start", "end"]


# ------------------------------------------------------------------ mapping
def test_contract_asset_conforms_and_hides_internals():
    jsonschema = pytest.importorskip("jsonschema")
    from test_interfaces import _contract_path, _jsonschema, _keys_equal
    S = yaml.safe_load(_contract_path().read_text())["components"]["schemas"]["Asset"]
    svc, fake, _ = make()
    for name in ("billing-portal", "zap-app", "aspm-server", "broken-one"):
        a = svc.update(name, AssetUpdate(criticality="high"))
        d = a.model_dump(mode="json")
        _keys_equal(d, S)
        jsonschema.validate(d, _jsonschema(S))
        assert not [k for k in d["tool_options"] if k.startswith("_")]


def test_tool_option_secrets_are_masked():
    from aspm.models import Asset as OAsset
    a = OAsset(id=1, name="x", product_type="Applications", kind="app", criticality="high", criticality_weight=4,
               tool_options={"zap": {"api_key": "K", "exclude": ["/a"], "login": {"password": "P"}}, "_cadence_override": {"zap": "1d"}})
    out = W.to_contract_asset(a).tool_options
    assert out == {"zap": {"api_key": "***", "exclude": ["/a"], "login": {"password": "***"}}}


@pytest.mark.parametrize("msg,field", [
    ("prod_url: 'x' is not a valid http(s) URL", "prod_url"), ("repo_ref: 'x' is not a valid git ref", "repo_ref"),
    ("image: 'x' is not a valid image reference", "images"), ("host: 'x' is not a valid IP or host name", "hosts"),
    ("server 'x' is not an existing server asset", "servers"), ("scan tool 'x' is not enabled (enabled: nuclei)", "scans"),
    ("cadence for nuclei: '1w' must look like 12h or 7d", "cadence"), ("kind must be 'app' or 'server'", "kind"),
    ("name must be lowercase letters", "name"), ("criticality must be one of: a, b", "criticality"),
    ("wazuh_agent: 'x' is not a valid agent name", "wazuh_agent"), ("something else entirely", None)])
def test_error_sentences_are_mapped_to_fields(msg, field):
    assert W.detail_from(msg).field == field and W.detail_from(msg).reason == msg


# ------------------------------------------------------------------ the write client
class Resp:
    def __init__(self, code=200, body=None, bad_json=False):
        self.status_code, self._b, self._bad = code, body, bad_json
        self.text = f"<html>{SECRET} dojo.internal.example</html>"

    def json(self):
        if self._bad:
            raise ValueError(SECRET)
        return self._b


class Sess:
    def __init__(self, outcome):
        self.outcome, self.headers, self.verify, self.calls = outcome, {}, True, []

    def request(self, method, url, json=None, timeout=None):
        self.calls.append((method, url, json, timeout))
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def wc(outcome):
    c = WriteDojoClient("https://dojo.internal.example/", SECRET, True, 8)
    c.s = Sess(outcome)
    return c


def test_write_client_only_creates_or_patches_products():
    c = wc(Resp(200, {"id": 1}))
    assert c.create_product({"name": "a"}) == {"id": 1} and c.update_product(5, {"tags": []}) == {"id": 1}
    assert [(m, u.split(".example")[1]) for m, u, *_ in c.s.calls] == [("POST", "/api/v2/products/"), ("PATCH", "/api/v2/products/5/")]
    assert c.s.calls[0][3] == 8
    n = len(c.s.calls)
    for method, path in (("DELETE", "/api/v2/products/5/"), ("PATCH", "/api/v2/findings/5/"), ("POST", "/api/v2/products/5/"),
                         ("PATCH", "/api/v2/products/"), ("POST", "/api/v2/findings/"), ("PUT", "/api/v2/products/5/"),
                         ("PATCH", "/api/v2/products/5/../x/"), ("PATCH", "/api/v2/products/abc/")):
        with pytest.raises(RuntimeError, match="only create or patch products"):
            c._write(method, path, {})
    for call in (lambda: c.post_json("/x", {}), lambda: c.patch_finding(1, {}), lambda: c.post_file("/x", {}, None),
                 lambda: c.ensure_cicd_engagement("a", "b")):
        with pytest.raises(RuntimeError):
            call()
    assert len(c.s.calls) == n


@pytest.mark.parametrize("outcome,reason", [
    (requests.ConnectTimeout("dojo.internal.example"), "timeout"), (requests.ConnectionError("dojo.internal.example"), "unreachable"),
    (Resp(401), "unauthorized"), (Resp(403), "forbidden"), (Resp(400), "error"), (Resp(500), "error"),
    (Resp(200, bad_json=True), "malformed"), (Resp(200, [1]), "malformed")])
def test_write_client_errors_are_typed_and_never_leak(outcome, reason):
    with pytest.raises(UpstreamUnavailable) as e:
        wc(outcome).update_product(5, {"tags": []})
    assert (e.value.source, e.value.reason) == ("defectdojo", reason)
    assert SECRET not in str(e.value) + repr(e.value) and "internal" not in str(e.value) and e.value.__cause__ is None
    with pytest.raises(NotFound):
        wc(Resp(404)).update_product(5, {})


def test_read_and_write_clients_cannot_do_each_others_work():
    r = ReadDojoClient("https://d", "read-token", True, 5)
    with pytest.raises(RuntimeError):
        r.create_product({})
    with pytest.raises(RuntimeError):
        r.update_product(1, {})
