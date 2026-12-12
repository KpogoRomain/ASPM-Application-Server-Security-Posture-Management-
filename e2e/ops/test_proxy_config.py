"""Step B: the reverse proxy configuration. Caddy itself is not run here (it is not installed in the test machine);
these tests pin the properties the design depends on, and `aspm-web proxy-validate` runs the real `caddy validate` on the server."""
import re
from pathlib import Path

import pytest
import yaml

from conftest import ROOT

CADDY = ROOT / "deploy/proxy/Caddyfile"


def block(text, header):
    """The brace-balanced body that follows `header {` ."""
    text = re.sub(r"(?m)^\s*#.*$", "", text)
    i = text.index(header)
    j = re.compile(r"(?<!\$)\{(?!\$)").search(text, i + len(header.rstrip("{")) if "{$" not in header else i).start()
    if "{$" in header:
        j = text.index("} {", i) + 2
    depth, k = 0, j
    while True:
        if text[k] == "{":
            depth += 1
        elif text[k] == "}":
            depth -= 1
            if depth == 0:
                return text[j + 1:k]
        k += 1


def test_braces_balance_in_every_proxy_file():
    for f in ROOT.glob("deploy/proxy/*.caddyfile"), [CADDY]:
        for p in f:
            t = re.sub(r"#.*", "", p.read_text())
            t = re.sub(r"\{\$[A-Z_]+(:[^}]*)?\}|\{remote_host\}|\{path\}", "", t)
            assert t.count("{") == t.count("}"), p


def test_api_route_streams_without_buffering_or_compression_and_replaces_forwarded_for():
    t = CADDY.read_text()
    api = block(t, "handle /api/v1/*")
    assert "flush_interval -1" in api
    assert "encode" not in api, "compression would buffer server-sent events"
    assert "header_up X-Forwarded-For {remote_host}" in api, "the client's own header must be replaced, never appended to"
    assert "read_timeout" not in api and "write_timeout" not in api, "an event stream may stay open up to the API's own limit"
    assert "reverse_proxy {$ASPM_API_UPSTREAM:api:8000}" in api
    assert "handle /api/*" in t and "respond 404" in block(t, "handle /api/*"), "other /api paths must not fall through to the SPA"


def test_spa_routes_cache_assets_forever_and_revalidate_everything_else():
    t = CADDY.read_text()
    assets = block(t, "handle /static/*")
    spa = t[t.rindex("\thandle {"):]
    assert "immutable" in assets and "no-cache" in spa and "try_files {path} /index.html" in spa
    assert "/static/*" in t and "handle /assets" not in t, "/assets/... are pages of the app, not files"


def test_security_headers_present():
    t = CADDY.read_text()
    for h in ("Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy",
              "Content-Security-Policy", "-Server"):
        assert h in t, h
    assert "frame-ancestors 'none'" in t


def test_access_log_drops_cookies_and_credentials():
    log = block(CADDY.read_text(), "log")
    for h in ("request>headers>Cookie delete", "request>headers>Authorization delete", "request>headers>X-Csrf-Token delete", "resp_headers>Set-Cookie delete"):
        assert h in log, h


def test_health_listener_is_loopback_plain_http_and_exposes_one_path():
    t = CADDY.read_text()
    h = block(t, "http://127.0.0.1:")
    assert "bind 127.0.0.1" in h and "handle /healthz" in h and "respond 404" in h


def test_http3_and_admin_api_are_off():
    t = CADDY.read_text()
    assert "admin off" in t and "protocols h1 h2" in t


def test_every_tls_mode_has_a_snippet_and_every_variable_is_passed_by_compose():
    for mode in ("internal", "acme", "custom"):
        assert (ROOT / f"deploy/proxy/tls-{mode}.caddyfile").is_file(), mode
    assert "tls internal" in (ROOT / "deploy/proxy/tls-internal.caddyfile").read_text()
    assert "/certs/fullchain.pem /certs/privkey.pem" in (ROOT / "deploy/proxy/tls-custom.caddyfile").read_text()
    used = set()
    for p in [CADDY, *ROOT.glob("deploy/proxy/*.caddyfile")]:
        used |= set(re.findall(r"\{\$([A-Z_]+)", p.read_text()))
    passed = set(yaml.safe_load((ROOT / "compose/proxy.yml").read_text())["services"]["proxy"]["environment"])
    assert used <= passed, f"Caddy reads variables compose does not pass: {sorted(used - passed)}"


def test_placeholder_page_exists_so_the_proxy_can_start_before_the_front_end():
    assert "front end has not been installed" in (ROOT / "deploy/proxy/placeholder/index.html").read_text()


def test_the_development_mock_service_worker_is_never_served():
    t = CADDY.read_text()
    assert "respond 404" in block(t, "handle /mockServiceWorker.js")
    assert t.index("handle /mockServiceWorker.js") < t.index("handle /static/*"), "it must come before the SPA fallback"
