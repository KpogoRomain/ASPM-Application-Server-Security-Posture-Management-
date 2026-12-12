"""A stand-in for the ASPM stack, used ONLY to test the end-to-end suite itself on a machine without the real stack
(see test_selftest_suite.py). It follows contracts/openapi.yaml 1.2.6 for the routes the suite uses, and mimics the
proxy's edge behaviour (HTTP to HTTPS redirect, security headers, 404 rules). It is not the product and proves nothing about it."""
from __future__ import annotations

import json
import secrets
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from totp import totp

PERMS = {"administrator": ["users.manage", "users.read", "audit.read", "settings.manage", "scans.launch", "scans.read", "findings.read", "assets.read", "roles.read"],
         "operator": ["scans.launch", "scans.read", "findings.read", "assets.read"], "viewer": ["scans.read", "findings.read", "assets.read"]}
SECURITY_HEADERS = {"Strict-Transport-Security": "max-age=31536000; includeSubDomains", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
                    "Referrer-Policy": "no-referrer", "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"}


class Stack:
    def __init__(self, data_dir: Path, event_delay: float = 0.15, findings: int = 2):
        self.data_dir, self.event_delay, self.findings = data_dir, event_delay, findings
        self.lock = threading.RLock()
        self.users: dict[str, dict] = {}
        self.sessions: dict[str, dict] = {}
        self.audit: list[dict] = []
        self.scans: dict[str, dict] = {}
        self.token = secrets.token_urlsafe(24)
        (data_dir / "bootstrap-token").write_text(self.token)
        self.next_scan = 1

    def record(self, action, rtype, rid, outcome, actor=None, **meta):
        self.audit.append({"id": secrets.token_hex(8), "occurred_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "actor_id": actor["id"] if actor else None,
                           "actor_username": actor["username"] if actor else None, "action": action, "resource_type": rtype, "resource_id": rid, "outcome": outcome,
                           "request_id": secrets.token_hex(6), "source_ip": "127.0.0.1", "metadata": meta})


def make_handler(stack: Stack, mode: str):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "x"

        def log_message(self, *a):
            pass

        def send_header(self, keyword, value):                  # like the proxy: no Server banner
            if keyword.lower() != "server":
                super().send_header(keyword, value)

        # ---- plumbing -----------------------------------------------------------------------------------------------------------------------
        def send_json(self, status, body, extra=None, edge=True):
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            if edge:
                for k, v in SECURITY_HEADERS.items():
                    self.send_header(k, v)
            for c in self._new_cookies:
                self.send_header("Set-Cookie", c)
            self.end_headers()
            self.wfile.write(raw)

        def err(self, status, code, message="x"):
            self.send_json(status, {"error": {"code": code, "message": message, "details": [], "request_id": "r-" + secrets.token_hex(4)}})

        def ok(self, data, status=200):
            self.send_json(status, {"data": data, "meta": {"request_id": "r-" + secrets.token_hex(4)}})

        def cookies(self):
            return dict(p.strip().split("=", 1) for p in self.headers.get("Cookie", "").split(";") if "=" in p)

        def session(self):
            sid = self.cookies().get("aspm_session")
            s = stack.sessions.get(sid) if sid else None
            if s and s["user"].get("disabled"):
                return None
            return s

        def start(self):
            self._new_cookies = []
            if "aspm_csrf" not in self.cookies():
                self._csrf = secrets.token_urlsafe(16)
                self._new_cookies.append(f"aspm_csrf={self._csrf}; Path=/; Secure; SameSite=Strict")
            else:
                self._csrf = self.cookies()["aspm_csrf"]

        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > 10 * 1024 * 1024:
                return "TOO_BIG"
            raw = self.rfile.read(n) if n else b""
            return json.loads(raw) if raw else {}

        def csrf_ok(self):
            return self.headers.get("X-CSRF-Token") == self.cookies().get("aspm_csrf") and bool(self.cookies().get("aspm_csrf"))

        def me(self, s):
            u = s["user"]
            if s["state"] == "authenticated":
                return {"id": u["id"], "username": u["username"], "state": "authenticated", "roles": u["roles"], "permissions": PERMS[u["roles"][0]]}
            return {"id": u["id"], "username": u["username"], "state": s["state"], "roles": [], "permissions": []}

        def need(self, perm):
            s = self.session()
            if not s:
                self.err(401, "UNAUTHENTICATED", "no session")
                return None
            if s["state"] != "authenticated":
                self.err(401, "MFA_REQUIRED", "finish signing in")
                return None
            if perm not in PERMS[s["user"]["roles"][0]]:
                stack.record("authz.check", "permission", perm, "denied", s["user"])
                self.err(403, "FORBIDDEN", "not allowed")
                return None
            return s

        def next_state(self, u):
            if u.get("must_change"):
                return "password_change_required"
            return "mfa_required" if u.get("secret") else "mfa_enrollment_required"

        # ---- dispatch -----------------------------------------------------------------------------------------------------------------------
        def do_GET(self): self.route("GET")
        def do_POST(self): self.route("POST")
        def do_PATCH(self): self.route("PATCH")
        def do_PUT(self): self.route("PUT")
        def do_DELETE(self): self.route("DELETE")

        def route(self, method):
            with_lock = stack.lock
            self.start()
            u = urlsplit(self.path)
            path, q = u.path, parse_qs(u.query)
            if mode == "plain-redirect":
                self.send_response(308)
                self.send_header("Location", "https://" + self.headers.get("Host", "x") + self.path)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path == "/mockServiceWorker.js" or path.startswith("/static/") or (path.startswith("/api/") and not path.startswith("/api/v1/")):
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if not path.startswith("/api/v1/"):
                raw = b"<!doctype html><title>ASPM</title><div id=root></div>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                for k, v in SECURITY_HEADERS.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)
                return
            p = path[len("/api/v1"):]
            b = self.body() if method in ("POST", "PATCH", "PUT") else {}
            if b == "TOO_BIG":
                self.send_response(413)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            if method != "GET" and p not in ("/auth/login",) and not self.csrf_ok():
                return self.err(403, "FORBIDDEN", "csrf")
            if method == "POST" and p == "/auth/login" and not self.csrf_ok():
                return self.err(403, "FORBIDDEN", "csrf")
            with with_lock:
                self.dispatch(method, p, q, b)

        def dispatch(self, method, p, q, b):
            S = stack
            if (method, p) == ("GET", "/system/health"):
                return self.ok({"status": "ok"})
            if (method, p) == ("GET", "/auth/me"):
                s = self.session()
                return self.ok(self.me(s)) if s else self.err(401, "UNAUTHENTICATED", "no session")
            if (method, p) == ("POST", "/setup/bootstrap"):
                if any("administrator" in u["roles"] for u in S.users.values()):
                    return self.err(404, "NOT_FOUND")
                tok = b.get("setup_token")
                if not tok or not secrets.compare_digest(tok, S.token):
                    return self.err(403, "FORBIDDEN", "setup token")
                u = {"id": "u-" + secrets.token_hex(3), "username": b["username"], "password": b["password"], "roles": ["administrator"]}
                S.users[u["username"]] = u
                (S.data_dir / "bootstrap-token").unlink(missing_ok=True)
                S.record("user.create", "user", u["id"], "success", None, operation="bootstrap")
                return self.ok({"id": u["id"]})
            if (method, p) == ("POST", "/auth/login"):
                u = S.users.get(b.get("username"))
                if not u or u.get("disabled") or u["password"] != b.get("password"):
                    S.record("auth.login", "session", None, "failure", None)
                    return self.err(401, "UNAUTHENTICATED", "Invalid username or password")
                sid = secrets.token_urlsafe(24)
                S.sessions[sid] = {"user": u, "state": self.next_state(u)}
                self._new_cookies.append(f"aspm_session={sid}; Path=/; HttpOnly; Secure; SameSite=Strict")
                S.record("auth.login", "session", sid[:6], "success", u)
                return self.ok({"state": S.sessions[sid]["state"]})
            s = self.session()
            if p == "/auth/password/change":
                if not s:
                    return self.err(401, "UNAUTHENTICATED")
                u = s["user"]
                if u["password"] != b.get("current_password") or len(b.get("new_password", "")) < 12:
                    return self.err(422, "VALIDATION_ERROR")
                u["password"], u["must_change"] = b["new_password"], False
                s["state"] = self.next_state(u)
                S.record("auth.password.change", "user", u["id"], "success", u)
                return self.ok({"state": s["state"]})
            if p == "/auth/mfa/enroll/start":
                if not s or s["state"] != "mfa_enrollment_required":
                    return self.err(409 if s else 401, "CONFLICT" if s else "UNAUTHENTICATED")
                s["pending"] = "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(32))
                return self.send_json(200, {"data": {"otpauth_uri": "otpauth://totp/x", "secret_b32": s["pending"], "qr_svg": "<svg/>"}, "meta": {"request_id": "r"}}, {"Cache-Control": "no-store"})
            if p == "/auth/mfa/enroll/confirm":
                if not s or "pending" not in s or b.get("code") != totp(s["pending"]):
                    return self.err(422, "VALIDATION_ERROR")
                s["user"]["secret"], s["state"] = s["pending"], "authenticated"
                S.record("auth.mfa.enroll", "user", s["user"]["id"], "success", s["user"])
                return self.send_json(200, {"data": {"recovery_codes": [secrets.token_hex(5) for _ in range(10)]}, "meta": {"request_id": "r"}}, {"Cache-Control": "no-store"})
            if p == "/auth/mfa/verify":
                if not s or s["state"] != "mfa_required":
                    return self.err(401, "UNAUTHENTICATED")
                if b.get("code") != totp(s["user"]["secret"]):
                    return self.err(401, "UNAUTHENTICATED", "Invalid code")
                s["state"] = "authenticated"
                S.record("auth.mfa.verify", "user", s["user"]["id"], "success", s["user"])
                return self.ok({"state": "authenticated"})
            if (method, p) == ("POST", "/auth/logout"):
                if s:
                    S.sessions = {k: v for k, v in S.sessions.items() if v is not s}
                    S.record("auth.logout", "session", None, "success", s["user"])
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if (method, p) == ("GET", "/roles"):
                a = self.need("roles.read") if False else self.need("scans.read")
                return self.ok([{"id": r, "name": r} for r in PERMS]) if a else None
            if (method, p) == ("POST", "/users"):
                a = self.need("users.manage")
                if not a:
                    return
                if b["username"] in S.users:
                    return self.err(409, "CONFLICT")
                u = {"id": "u-" + secrets.token_hex(3), "username": b["username"], "password": b["initial_password"], "roles": b["roles"], "must_change": True}
                S.users[u["username"]] = u
                S.record("user.create", "user", u["id"], "success", a["user"], username=u["username"])
                return self.ok({"id": u["id"], "username": u["username"], "roles": u["roles"], "mfa_enabled": False, "active": True}, 201)
            if method == "PATCH" and p.startswith("/users/"):
                a = self.need("users.manage")
                return self.ok({}) if a else None
            if method == "POST" and p.startswith("/users/") and p.endswith("/disable"):
                a = self.need("users.manage")
                if not a:
                    return
                uid = p.split("/")[2]
                for u in S.users.values():
                    if u["id"] == uid:
                        u["disabled"] = True
                        S.record("user.disable", "user", uid, "success", a["user"])
                return self.ok({"id": uid, "active": False})
            if (method, p) == ("PATCH", "/settings"):
                a = self.need("settings.manage")
                return self.ok({}) if a else None
            if (method, p) == ("GET", "/audit"):
                a = self.need("audit.read")
                if not a:
                    return
                S.record("audit.read", "audit", None, "success", a["user"])
                rows = list(reversed(S.audit))
                if q.get("actor_id"):
                    rows = [x for x in rows if x["actor_id"] == q["actor_id"][0]]
                if q.get("action"):
                    rows = [x for x in rows if x["action"] == q["action"][0]]
                return self.ok(rows)
            if (method, p) in (("POST", "/audit"), ("PUT", "/audit"), ("PATCH", "/audit"), ("DELETE", "/audit")):
                return self.err(405, "NOT_FOUND")
            if (method, p) == ("POST", "/scans"):
                a = self.need("scans.launch")
                if not a:
                    return
                if b.get("asset_id") != "demo-asset":
                    S.record("scan.request", "asset", b.get("asset_id"), "failure", a["user"])
                    return self.err(404, "NOT_FOUND")
                sid = f"run-{S.next_scan}"
                S.next_scan += 1
                S.scans[sid] = {"id": sid, "asset_id": b["asset_id"], "scanner": b["scanner"], "profile": b["profile"], "status": "requested", "started": time.time()}
                S.record("scan.request", "scan", sid, "success", a["user"], asset_id=b["asset_id"])
                return self.ok(S.scans[sid], 202)
            if (method, p) == ("GET", "/scans/tools"):
                a = self.need("scans.read")
                return self.ok([{"tool": "nuclei", "runner": "docker", "profiles": [{"name": "passive", "environment": "preproduction", "applies_to": "app"}]}]) if a else None
            if method == "GET" and p.startswith("/scans/") and p.endswith("/logs"):
                a = self.need("scans.read")
                return self.ok({"lines": [], "next": 0}) if a else None
            if method == "GET" and p.startswith("/scans/"):
                a = self.need("scans.read")
                if not a:
                    return
                sc = S.scans.get(p.split("/")[2])
                if not sc:
                    return self.err(404, "NOT_FOUND")
                sc["status"] = "completed" if time.time() - sc["started"] > S.event_delay * 4 else "running"
                return self.ok(sc)
            if method == "GET" and p.startswith("/jobs/") and p.endswith("/events"):
                a = self.need("scans.read")
                if not a:
                    return
                return self.stream(p.split("/")[2], int(self.headers.get("Last-Event-ID") or 0))
            if (method, p) == ("GET", "/findings"):
                a = self.need("findings.read")
                if not a:
                    return
                sc = [x for x in S.scans.values() if x["asset_id"] == (q.get("asset") or [""])[0]]
                n = S.findings if sc and time.time() - sc[0]["started"] > S.event_delay * 4 else 0
                return self.ok([{"id": str(i), "title": "finding", "severity": "high"} for i in range(n)])
            self.err(404, "NOT_FOUND")

        def stream(self, scan_id, last):
            sc = stack.scans.get(scan_id)
            if not sc:
                return self.err(404, "NOT_FOUND")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Connection", "close")
            self.end_headers()
            types = ["scan.requested", "scan.queued", "scan.stage_changed", "scan.completed"]
            for seq, t in enumerate(types, start=1):
                if seq <= last:
                    continue
                time.sleep(stack.event_delay)
                ev = {"event_id": f"e{seq}", "event_type": t, "occurred_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "job_id": scan_id, "sequence": seq, "data": {}}
                try:
                    self.wfile.write(f"id: {seq}\ndata: {json.dumps(ev)}\n\n".encode())
                    self.wfile.flush()
                except OSError:
                    return
            self.close_connection = True

    return H


class Running:
    def __init__(self, stack: Stack, cert: tuple[str, str] | None = None):
        self.stack = stack
        self.servers = []
        main = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(stack, "app"))
        if cert:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*cert)
            main.socket = ctx.wrap_socket(main.socket, server_side=True)
        redirect = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(stack, "plain-redirect"))
        for s in (main, redirect):
            s.daemon_threads = True
            threading.Thread(target=s.serve_forever, daemon=True).start()
            self.servers.append(s)
        self.port, self.http_port = main.server_address[1], redirect.server_address[1]

    def stop(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()
