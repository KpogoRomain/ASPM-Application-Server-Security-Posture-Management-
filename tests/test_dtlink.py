"""Dependency-Track -> DefectDojo link (properties + CI/CD engagement)."""
import pytest

from aspm.dojo import DojoClient, DojoError
from aspm.dtlink import link_engagement_name, link_enabled, link_project
from aspm.dtrack import DTrackClient, DTrackError
from test_pipeline import env  # noqa: F401  (pytest fixture defined there, reused as in test_dtrack)


class Resp:
    def __init__(self, status=200, body=None, text=""):
        self.status_code, self._b, self.text, self.headers = status, body, text, {}

    def json(self):
        return self._b


class RoutedHTTP:
    """Fake requests.Session: answers by (METHOD, path); records every call."""
    def __init__(self, routes):
        self.routes, self.calls, self.headers = routes, [], {}

    def request(self, method, url, timeout=0, **kw):
        path = url.split("8081", 1)[-1]
        self.calls.append((method, path, kw))
        return self.routes[(method, path)] if not callable(self.routes[(method, path)]) \
            else self.routes[(method, path)]()


def dt(routes):
    c = DTrackClient("http://dt:8081/", "key")
    c.s = RoutedHTTP(routes)
    return c


def test_lookup_project_found_and_retry(monkeypatch):
    monkeypatch.setattr("aspm.dtrack.time.sleep", lambda s: None)
    c = dt({("GET", "/api/v1/project/lookup"): Resp(200, {"uuid": "u-1"})})
    assert c.lookup_project("app/nginx", "1.25") == "u-1"
    assert c.s.calls[0][2]["params"] == {"name": "app/nginx", "version": "1.25"}
    c = dt({("GET", "/api/v1/project/lookup"): Resp(404)})
    assert c.lookup_project("a", "b", retries=3) is None and len(c.s.calls) == 3


def test_lookup_project_error():
    with pytest.raises(DTrackError, match="HTTP 500"):
        dt({("GET", "/api/v1/project/lookup"): Resp(500, text="x")}).lookup_project("a", "b")


def test_ensure_property_create_update_unchanged():
    path = "/api/v1/project/u/property"
    ok = Resp(201, {})
    c = dt({("GET", path): Resp(200, []), ("PUT", path): ok})
    assert c.ensure_property("u", "integrations", "defectdojo.engagementId", "7") == "created"
    assert c.s.calls[1][0] == "PUT" and c.s.calls[1][2]["json"] == {
        "groupName": "integrations", "propertyName": "defectdojo.engagementId",
        "propertyValue": "7", "propertyType": "STRING"}
    have = [{"groupName": "integrations", "propertyName": "defectdojo.engagementId",
             "propertyValue": "3"}]
    c = dt({("GET", path): Resp(200, have), ("POST", path): Resp(200, {})})
    assert c.ensure_property("u", "integrations", "defectdojo.engagementId", "7") == "updated"
    assert c.s.calls[1][0] == "POST"
    c = dt({("GET", path): Resp(200, have)})
    assert c.ensure_property("u", "integrations", "defectdojo.engagementId", "3") == "unchanged"
    assert len(c.s.calls) == 1                              # no write when nothing changes


def test_ensure_property_boolean_case_insensitive():
    have = [{"groupName": "integrations", "propertyName": "defectdojo.reimport",
             "propertyValue": "True"}]
    c = dt({("GET", "/api/v1/project/u/property"): Resp(200, have)})
    assert c.ensure_property("u", "integrations", "defectdojo.reimport", "true",
                             "BOOLEAN") == "unchanged"


def test_ensure_property_write_error():
    path = "/api/v1/project/u/property"
    with pytest.raises(DTrackError, match="HTTP 409"):
        dt({("GET", path): Resp(200, []), ("PUT", path): Resp(409, text="dup")}) \
            .ensure_property("u", "g", "n", "v")


# ------------------------------------------------------------------ Dojo side
class DojoHTTP:
    def __init__(self, products, engagements, post_status=201):
        self.products, self.engagements, self.posted = products, engagements, []
        self.post_status = post_status

    def get(self, url, params=None, timeout=0):
        data = self.products if "/products/" in url else self.engagements
        return Resp(200, {"count": len(data), "results": data})

    def post(self, url, json=None, timeout=0):
        self.posted.append((url, json))
        return Resp(self.post_status, {"id": 99}, text="bad")


def dojo(products, engagements, **kw):
    c = DojoClient("http://dojo:8080", "tok")
    c.s = DojoHTTP(products, engagements, **kw)
    return c


def test_engagement_reused_when_present():
    c = dojo([{"id": 5, "name": "app"}], [{"id": 12, "name": "dependency-track-prod"}])
    assert c.ensure_cicd_engagement("app", "dependency-track-prod") == 12
    assert c.s.posted == []


def test_engagement_created_as_cicd_when_missing():
    c = dojo([{"id": 5, "name": "app"}], [{"id": 1, "name": "trivy-prod"}])
    assert c.ensure_cicd_engagement("app", "dependency-track-prod") == 99
    url, body = c.s.posted[0]
    assert url.endswith("/api/v2/engagements/")
    assert body["product"] == 5 and body["engagement_type"] == "CI/CD"
    assert body["status"] == "In Progress" and body["target_end"] > body["target_start"]


def test_engagement_product_must_match_exactly():
    c = dojo([{"id": 5, "name": "app-other"}], [])
    with pytest.raises(DojoError, match="not found"):
        c.ensure_cicd_engagement("app", "dependency-track-prod")


def test_engagement_create_error():
    c = dojo([{"id": 5, "name": "app"}], [], post_status=400)
    with pytest.raises(DojoError, match="HTTP 400"):
        c.ensure_cicd_engagement("app", "x")


# ----------------------------------------------------------------- link_project
class FakeDojoEng:
    def ensure_cicd_engagement(self, product, name):
        self.args = (product, name)
        return 7


class FakeDTLink:
    def __init__(self, uuid="u-1"):
        self.uuid, self.props = uuid, []

    def lookup_project(self, name, version):
        return self.uuid

    def ensure_property(self, uuid, group, name, value, ptype):
        self.props.append((uuid, group, name, value, ptype))
        return "created"


def test_link_project_sets_three_properties():
    d, t = FakeDojoEng(), FakeDTLink()
    note = link_project(t, d, "app", "app/nginx", "1.25-alpine")
    assert d.args == ("app", "dependency-track-prod")
    assert t.props == [
        ("u-1", "integrations", "defectdojo.engagementId", "7", "STRING"),
        ("u-1", "integrations", "defectdojo.reimport", "true", "BOOLEAN"),
        ("u-1", "integrations", "defectdojo.testTitle", "app/nginx:1.25-alpine", "STRING")]
    assert "engagement dependency-track-prod (#7)" in note


def test_link_project_missing_project_raises():
    with pytest.raises(DTrackError, match="not found in Dependency-Track"):
        link_project(FakeDTLink(uuid=None), FakeDojoEng(), "app", "x", "1")


def test_settings_switches():
    class S:
        dtrack = None
    assert not link_enabled(S) and link_engagement_name(S) == "dependency-track-prod"
    S.dtrack = {"url": "u", "defectdojo": {"enabled": True, "engagement": "dt-main"}}
    assert link_enabled(S) and link_engagement_name(S) == "dt-main"


# --------------------------------------------------------------------- pipeline
def _job(env, manifests, **kw):
    from fakes import FakeRunner
    from test_pipeline import job
    return job(env, manifests, "trivy", "image", "nginx:1.25-alpine", runner=FakeRunner(), **kw)


def _enabled(env):
    env["settings"] = env["settings"].model_copy(
        update={"dtrack": {"defectdojo": {"enabled": True}}})


def test_pipeline_links_after_upload(env, manifests, monkeypatch):
    from aspm.pipeline import execute_job
    from fakes import FakeDojo
    from test_dtrack import FakeDT
    seen = []
    monkeypatch.setattr("aspm.pipeline.link_project",
                        lambda *a, **k: seen.append((a[2:5], k)) or "linked-note")
    _enabled(env)
    res = execute_job(**_job(env, manifests, dojo=FakeDojo(), dtrack=FakeDT()))
    assert res.status == "success", res.error
    assert seen == [(("app", "app/nginx", "1.25-alpine"), {"engagement": "dependency-track-prod"})]
    assert "linked-note" in res.notes


def test_pipeline_link_failure_does_not_fail_run(env, manifests, monkeypatch):
    from aspm.pipeline import execute_job
    from fakes import FakeDojo
    from test_dtrack import FakeDT

    def boom(*a, **k):
        raise DTrackError("props refused")
    monkeypatch.setattr("aspm.pipeline.link_project", boom)
    _enabled(env)
    res = execute_job(**_job(env, manifests, dojo=FakeDojo(), dtrack=FakeDT()))
    assert res.status == "success"
    assert any("DefectDojo link skipped: props refused" in n for n in res.notes)


def test_pipeline_link_off_by_default(env, manifests, monkeypatch):
    from aspm.pipeline import execute_job
    from fakes import FakeDojo
    from test_dtrack import FakeDT
    monkeypatch.setattr("aspm.pipeline.link_project",
                        lambda *a, **k: pytest.fail("must not be called"))
    res = execute_job(**_job(env, manifests, dojo=FakeDojo(), dtrack=FakeDT()))
    assert res.status == "success"
