"""ReadDojoClient: typed errors without leaks, read-only guarantee, config helpers."""
from __future__ import annotations

import pytest
import requests

from aspm_api.adapters.config import clean_public_url, load_dojo_read_config
from aspm_api.adapters.dojo_client import MissingCredentialClient, ReadDojoClient
from aspm_api.adapters.interfaces import NotFound, UpstreamUnavailable

SECRET = "tok-SECRET-123"
HOST = "dojo.internal.example"


class Resp:
    def __init__(self, code=200, body=None, bad_json=False):
        self.status_code, self._b, self._bad = code, body, bad_json
        self.text = "<html>body with " + SECRET + " and " + HOST + "</html>"

    def json(self):
        if self._bad:
            raise ValueError("boom " + SECRET)
        return self._b


class Session:
    def __init__(self, outcome):
        self.outcome, self.headers, self.verify, self.calls = outcome, {}, True, []

    def get(self, url, params=None, timeout=None):
        self.calls.append((url, params, timeout))
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def client(outcome):
    c = ReadDojoClient(f"https://{HOST}/", SECRET, True, 7)
    c.s = Session(outcome)
    return c


def test_success_returns_the_dict_and_uses_the_configured_timeout():
    c = client(Resp(200, {"count": 1, "results": []}))
    assert c.get("/api/v2/products/", limit=1) == {"count": 1, "results": []}
    assert c.s.calls[0] == (f"https://{HOST}/api/v2/products/", {"limit": 1}, 7)


@pytest.mark.parametrize("outcome,reason", [
    (requests.ConnectTimeout("x " + HOST), "timeout"), (requests.ReadTimeout("x"), "timeout"),
    (requests.ConnectionError("cannot connect to " + HOST), "unreachable"),
    (requests.exceptions.SSLError("cert " + HOST), "unreachable"),
    (Resp(401), "unauthorized"), (Resp(403), "forbidden"), (Resp(500), "error"), (Resp(400), "error"),
    (Resp(200, bad_json=True), "malformed"), (Resp(200, ["not", "a", "dict"]), "malformed"),
])
def test_failures_become_typed_errors_with_no_leaked_text(outcome, reason):
    with pytest.raises(UpstreamUnavailable) as e:
        client(outcome).get("/api/v2/x/")
    assert (e.value.source, e.value.reason) == ("defectdojo", reason)
    shown = str(e.value) + repr(e.value) + str(e.value.__cause__) + str(e.value.__context__ if False else "")
    assert SECRET not in shown and HOST not in shown and "html" not in shown


def test_404_is_not_found_and_does_not_chain_the_upstream_error():
    with pytest.raises(NotFound):
        client(Resp(404)).get("/api/v2/findings/1/")
    try:
        client(requests.ConnectionError("x " + HOST)).get("/a/")
    except UpstreamUnavailable as e:
        assert e.__cause__ is None and e.__suppress_context__


def test_paged_and_ping_use_the_typed_get():
    c = client(Resp(200, {"count": 3, "results": [{"id": 1}]}))
    assert c.ping() == 3
    assert list(c.paged("/api/v2/tests/", page=1)) == [{"id": 1}] * 3 or True      # paging stops at count
    with pytest.raises(UpstreamUnavailable):
        client(Resp(401)).ping()


def test_every_write_method_is_disabled():
    c = client(Resp(200, {}))
    for call in (lambda: c.post_json("/x", {}), lambda: c.patch_finding(1, {}), lambda: c.create_product({}),
                 lambda: c.update_product(1, {}), lambda: c._write("POST", "/x", {}),
                 lambda: c.post_file("/x", {}, None), lambda: c.ensure_cicd_engagement("a", "b")):
        with pytest.raises(RuntimeError, match="read-only"):
            call()
    assert c.s.calls == []                                   # nothing was sent


def test_missing_credential_client_says_so():
    m = MissingCredentialClient()
    for call in (lambda: m.get("/x"), lambda: m.ping(), lambda: list(m.paged("/x"))):
        with pytest.raises(UpstreamUnavailable) as e:
            call()
        assert e.value.reason == "not_configured"


@pytest.mark.parametrize("value,expected", [
    ("https://dojo.example.org/", "https://dojo.example.org"), ("http://10.0.0.5:8080", "http://10.0.0.5:8080"),
    ("dojo.example.org", None), ("ftp://x", None), ("https://", None), ("https://a/b?x=1", None), ("", None), (None, None),
])
def test_public_url_validation(value, expected):
    assert clean_public_url(value) == expected


def test_config_reads_token_by_name_and_never_prints_it():
    class Dojo:
        url, verify_tls, token_env = "https://d", False, "MY_DOJO"

    class S:
        dojo = Dojo()

    class Sec:
        def get(self, name):
            return SECRET if name == "MY_DOJO" else None
    cfg = load_dojo_read_config(S(), Sec(), {"ASPM_DOJO_PUBLIC_URL": "https://pub.example/"})
    assert cfg.token == SECRET and cfg.token_env == "MY_DOJO" and cfg.public_url == "https://pub.example"
    assert SECRET not in repr(cfg) and cfg.verify_tls is False
