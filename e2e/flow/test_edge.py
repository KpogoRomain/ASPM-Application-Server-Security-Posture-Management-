"""The edge: what the proxy and the API promise to every client, before anyone signs in. Needs an https stack."""
import pytest

from client import Api
from flowlib import brief, cfg, new_client  # noqa: F401  (fixture: cfg)


@pytest.fixture(scope="module")
def api(cfg):
    return new_client(cfg)


def test_health_answers_without_a_session(api):
    r = api.get("/api/v1/system/health")
    assert r.status == 200 and "data" in r.json() and "request_id" in r.json()["meta"]


def test_cleartext_port_redirects_to_https(cfg, api):
    if cfg.base_url.startswith("http://"):
        pytest.skip("the stack under test is http")
    r = api.plain_http("/some/page?x=1", port=cfg.http_port)
    assert r.status in (301, 308) and r.headers["location"].startswith("https://") and "/some/page?x=1" in r.headers["location"]


def test_security_headers_and_no_server_banner(cfg, api):
    if cfg.base_url.startswith("http://"):
        pytest.skip("the stack under test is http")
    r = api.get("/")
    h = r.headers
    assert r.status == 200 and "text/html" in h["content-type"]
    assert "max-age=" in h["strict-transport-security"] and h["x-content-type-options"] == "nosniff" and h["x-frame-options"].upper() == "DENY"
    assert "frame-ancestors 'none'" in h["content-security-policy"] and "referrer-policy" in h
    assert "server" not in h, "the proxy must not announce what it is"


def test_a_deep_link_serves_the_app_not_a_404(api):
    for path in ("/assets", "/assets/some-name", "/assets/some/deep/link", "/users/42"):          # /assets/... are PAGES of the app
        r = api.get(path)
        assert r.status == 200 and "text/html" in r.headers["content-type"], path


def test_a_missing_built_file_is_a_404_not_the_app(api):
    r = api.get("/static/this-file-does-not-exist.js")
    assert r.status == 404 and "text/html" not in r.headers.get("content-type", "")


def test_development_mock_service_worker_is_not_served(api):
    assert api.get("/mockServiceWorker.js").status == 404


def test_unknown_api_paths(api):
    assert api.get("/api/other").status == 404                              # not the API: plain 404
    r = api.get("/api/v1/this-route-does-not-exist")
    assert r.status in (401, 404)
    if r.status == 404:
        assert r.error["code"] == "NOT_FOUND" and r.error["request_id"]


def test_unauthenticated_api_answers_json_with_a_request_id_and_the_csrf_cookie(cfg):
    api = Api(cfg.base_url, ca_file=cfg.ca_file, connect=cfg.connect, allow_http=cfg.allow_http)
    r = api.get("/api/v1/auth/me")
    assert r.status == 401 and r.error["code"] == "UNAUTHENTICATED" and r.error["request_id"]
    assert any(c.startswith("aspm_csrf=") for c in r.set_cookies), "the CSRF cookie is handed out on the first response"
    if cfg.base_url.startswith("https://"):
        assert any("secure" in c.lower() for c in r.set_cookies if c.startswith("aspm_csrf=")), "the CSRF cookie must be Secure"


def test_event_stream_needs_a_session(api):
    r = api.get("/api/v1/jobs/run-1/events")
    assert r.status == 401 and r.error["code"] in ("UNAUTHENTICATED", "MFA_REQUIRED")


def test_oversized_body_is_refused_by_the_proxy(cfg, api):
    if cfg.base_url.startswith("http://"):
        pytest.skip("the 10 MB limit is the proxy's")
    try:
        r = api.request("POST", "/api/v1/auth/login", raw_body=b"x" * (11 * 1024 * 1024))
    except (BrokenPipeError, ConnectionResetError):
        return                                                              # the proxy closed the connection mid-upload: also a refusal
    assert r.status == 413
