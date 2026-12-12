import pytest

from aspm.config import Secrets
from aspm.dtrack import DTrackClient, DTrackError, split_project
from aspm.assets import build_assets
from aspm.pipeline import execute_job
from conftest import PTYPES, product
from fakes import FakeDojo, FakeRunner
from test_pipeline import NOW, env, job  # noqa: F401  (reuse fixtures/helpers)


class Resp:
    def __init__(self, status=200, body=None, headers=None, text=""):
        self.status_code, self._b, self.headers, self.text = status, body or {}, headers or {}, text

    def json(self):
        return self._b


class FakeHTTP:
    def __init__(self, resp):
        self.resp, self.calls, self.headers = resp, [], {}

    def request(self, method, url, timeout=0, **kw):
        self.calls.append((method, url, kw))
        return self.resp


def client(resp):
    c = DTrackClient("http://dt:8081/", "key")
    c.s = FakeHTTP(resp)
    return c


def test_split_project():
    assert split_project("demo/nginx:1.25-alpine", "latest") == ("demo/nginx", "1.25-alpine")
    assert split_project("demo/ghcr.io/acme/app:2.0", "x") == ("demo/ghcr.io/acme/app", "2.0")
    assert split_project("demo/repo", "main") == ("demo/repo", "main")
    assert split_project("demo/reg:5000/img", "latest") == ("demo/reg:5000/img", "latest")


def test_upload_bom_request(tmp_path):
    f = tmp_path / "sbom.json"; f.write_text("{}")
    c = client(Resp(200, {"token": "abc"}))
    assert c.upload_bom("demo/nginx", "1.25", f) == "abc"
    method, url, kw = c.s.calls[0]
    assert (method, url) == ("POST", "http://dt:8081/api/v1/bom")
    assert kw["data"] == {"projectName": "demo/nginx", "projectVersion": "1.25", "autoCreate": "true"}
    assert "bom" in kw["files"]


@pytest.mark.parametrize("status,msg", [(401, "rejected"), (403, "BOM_UPLOAD"), (500, "HTTP 500")])
def test_upload_errors(tmp_path, status, msg):
    f = tmp_path / "s.json"; f.write_text("{}")
    with pytest.raises(DTrackError, match=msg):
        client(Resp(status, text="boom")).upload_bom("a", "b", f)


def test_ping_counts_projects():
    assert client(Resp(200, headers={"X-Total-Count": "7"})).ping() == 7


def test_from_settings_needs_token(settings, monkeypatch):
    monkeypatch.delenv("DT_TOKEN", raising=False)
    with pytest.raises(DTrackError, match="DT_TOKEN"):
        DTrackClient.from_settings(settings)
    monkeypatch.setenv("DT_TOKEN", "k")
    assert DTrackClient.from_settings(settings).base.startswith("http")


class FakeDT:
    def __init__(self, fail=False):
        self.uploads, self.fail = [], fail

    def upload_bom(self, name, version, path):
        if self.fail:
            raise DTrackError("dt down")
        self.uploads.append((name, version, path.name, path.exists()))


def test_pipeline_uploads_image_sbom_with_tag_as_version(env, manifests):
    dt = FakeDT()
    res = execute_job(**job(env, manifests, "trivy", "image", "nginx:1.25-alpine",
                            runner=FakeRunner(), dojo=FakeDojo(), dtrack=dt))
    assert res.status == "success", res.error
    assert dt.uploads == [("app/nginx", "1.25-alpine", "sbom-image.cdx.json", True)]
    assert any("uploaded to Dependency-Track as app/nginx (version 1.25-alpine)" in n for n in res.notes)


def test_pipeline_repo_sbom_uses_repo_ref(env, manifests):
    env["asset"] = build_assets([product(1, "app", ["kind:app", "scan:trivy"],
        "---aspm---\nrepo: https://github.com/acme/app\nrepo_ref: develop\n---end---")],
        PTYPES, manifests, env["settings"])[0]
    dt = FakeDT()
    res = execute_job(**job(env, manifests, "trivy", "repo", "https://github.com/acme/app",
                            runner=FakeRunner(), dojo=FakeDojo(), dtrack=dt))
    assert res.status == "success", res.error
    assert dt.uploads[0][:2] == ("app/repo", "develop")


def test_dt_failure_fails_run_but_dojo_import_already_done(env, manifests):
    dojo = FakeDojo()
    res = execute_job(**job(env, manifests, "trivy", "image", "nginx:1.25-alpine",
                            runner=FakeRunner(), dojo=dojo, dtrack=FakeDT(fail=True)))
    assert res.status == "failed" and "dt down" in res.error and len(dojo.posts) == 1


def test_no_import_skips_upload(env, manifests):
    dt = FakeDT()
    res = execute_job(**job(env, manifests, "trivy", "image", "nginx:1.25-alpine",
                            runner=FakeRunner(), dojo=None, dtrack=dt, do_import=False))
    assert res.status == "success" and dt.uploads == []
