import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from conftest import ROOT

spec = importlib.util.spec_from_file_location("wazuh_probe", ROOT / "diagnostics" / "wazuh_probe.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

DOC = {"agent": {"id": "001", "name": "web-01"},
       "vulnerability": {"id": "CVE-2023-4911", "severity": "High", "score": {"base": 7.8}},
       "package": {"name": "libc6", "version": "2.36-9"}}


class Handler(BaseHTTPRequestHandler):
    root_forbidden = False        # simulate a least-privilege user (403 on the cluster root)

    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.end_headers(); self.wfile.write(body)

    def do_GET(self):
        if self.headers.get("Authorization") is None:
            return self._send(401, {"error": "auth"})
        if self.path == "/" and self.root_forbidden:
            return self._send(403, {"error": {"reason": "no permissions for [cluster:monitor/main]"}, "status": 403})
        if self.path == "/":
            return self._send(200, {"version": {"number": "4.9.2"}, "cluster_name": "wz"})
        if self.path.startswith("/_cat/indices"):
            return self._send(200, [{"index": "wazuh-states-vulnerabilities-main", "docs.count": "3"}])
        self._send(404, {})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if "aggs" in body:
            if body["aggs"]["agents"]["terms"]["field"] == "agent.name":
                return self._send(400, {"error": "keyword needed"})      # forces the .keyword fallback
            return self._send(200, {"aggregations": {
                "agents": {"buckets": [{"key": "web-01", "doc_count": 3}]},
                "severity": {"buckets": [{"key": "High", "doc_count": 3}]}}})
        self._send(200, {"hits": {"total": {"value": 3}, "hits": [{"_index": "wazuh-states-vulnerabilities-main", "_source": DOC}]}})


def serve():
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_probe_reports_version_fields_agents_and_never_prints_the_password(monkeypatch, tmp_path, capsys):
    srv = serve()
    assets = tmp_path / "assets.json"
    assets.write_text(json.dumps({"assets": [
        {"name": "demo-server", "targets": {"wazuh_agents": ["web-01"]}},
        {"name": "other", "targets": {"wazuh_agents": ["ghost"]}}]}))
    monkeypatch.setenv("WAZUH_INDEXER_URL", f"http://127.0.0.1:{srv.server_address[1]}")
    monkeypatch.setenv("WAZUH_USER", "aspm_read")
    monkeypatch.setenv("WAZUH_PASS", "s3cret-pass")
    out = tmp_path / "report.json"
    assert probe.main(["--assets", str(assets), "--out", str(out)]) == 0
    text = capsys.readouterr().out
    assert "version 4.9.2" in text and "vulnerability.id" in text and "package.name" in text
    assert "FOUND   demo-server" in text and "MISSING other" in text
    assert "s3cret-pass" not in text and "s3cret-pass" not in out.read_text()
    rep = json.loads(out.read_text())
    assert rep["agent_field"] == "agent.name.keyword" and rep["agents"] == {"web-01": 3}
    assert rep["vulnerability_documents"] == 3 and "vulnerability.severity" in rep["sample_fields"]
    srv.shutdown()


def test_probe_requires_credentials(monkeypatch, capsys):
    for v in ("WAZUH_INDEXER_URL", "WAZUH_USER", "WAZUH_PASS"):
        monkeypatch.delenv(v, raising=False)
    assert probe.main([]) == 2 and "Set WAZUH_INDEXER_URL" in capsys.readouterr().out


def test_probe_unreachable_indexer_is_a_clean_failure(monkeypatch, capsys):
    monkeypatch.setenv("WAZUH_INDEXER_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("WAZUH_USER", "u"); monkeypatch.setenv("WAZUH_PASS", "p")
    assert probe.main([]) == 1 and "[FAIL]" in capsys.readouterr().out


def test_probe_continues_for_a_least_privilege_user_that_cannot_read_the_cluster_root(monkeypatch, tmp_path, capsys):
    """Reported by the owner: 403 'no permissions for [cluster:monitor/main]' used to stop the probe."""
    Handler.root_forbidden = True
    try:
        srv = serve()
        monkeypatch.setenv("WAZUH_INDEXER_URL", f"http://127.0.0.1:{srv.server_address[1]}")
        monkeypatch.setenv("WAZUH_USER", "vuln_reader"); monkeypatch.setenv("WAZUH_PASS", "pw")
        out = tmp_path / "r.json"
        assert probe.main(["--out", str(out)]) == 0
        text = capsys.readouterr().out
        assert "[WARN] this user may not read the cluster root" in text and "vulnerability.id" in text
        rep = json.loads(out.read_text())
        assert rep["version"] is None and rep["agents"] == {"web-01": 3}
        srv.shutdown()
    finally:
        Handler.root_forbidden = False


class EmptyHandler(Handler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path.startswith("/wazuh-alerts-"):
            return self._send(200, {"hits": {"total": {"value": 2}, "hits": [
                {"_source": {"rule": {"groups": ["vulnerability-detector"]}, "data": {"vulnerability": {"cve": "CVE-2023-1"}}}}]}})
        if "aggs" in body:
            return self._send(200, {"aggregations": {"agents": {"buckets": []}, "severity": {"buckets": []}}})
        return self._send(200, {"hits": {"total": {"value": 0}, "hits": []}})


def test_probe_explains_zero_documents_and_checks_the_old_alert_layout(monkeypatch, tmp_path, capsys):
    srv = HTTPServer(("127.0.0.1", 0), EmptyHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("WAZUH_INDEXER_URL", f"http://127.0.0.1:{srv.server_address[1]}")
    monkeypatch.setenv("WAZUH_USER", "u"); monkeypatch.setenv("WAZUH_PASS", "p")
    out = tmp_path / "r.json"
    assert probe.main(["--out", str(out)]) == 0
    text = capsys.readouterr().out
    assert "0 documents" in text and "NOT yet a clean bill of health" in text
    assert "GET _cat/indices/wazuh-states-*?v" in text
    assert "pre-4.8 layout" in text and "CVE-2023-1" in text
    assert json.loads(out.read_text())["alerts_vulnerability_detector"] == 2
    srv.shutdown()
