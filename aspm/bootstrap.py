"""First-run bootstrap: configure DefectDojo and Dependency-Track through their APIs.

Run once by setup.sh (inside the orchestrator image, on the compose network) right after the
containers start. Idempotent: running it again changes nothing that is already right.

What it does
  DefectDojo   wait until the API answers; log in as admin; make sure the product types
               "Applications" and "Infrastructure" exist; create the least-privilege service
               account "aspm-orchestrator" (global role Writer) and obtain its API token;
               set the default SLA to 7/30/90/180 days (best effort).
  Dependency-Track
               wait until the API answers; replace the default admin/admin password; give the
               built-in "Automation" team the permissions ASPM needs; create its API key;
               switch on the DefectDojo integration (best effort).

Anything that cannot be done automatically is returned in Result.manual so setup.sh can print
it and point to docs/POST_INSTALL.md. Secrets are never printed; they go to the env file only.

Only `requests` and the standard library are used on purpose (testable without the rest of ASPM).
"""
from __future__ import annotations

import json
import secrets as pysecrets
import string
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

import requests

PRODUCT_TYPES = ("Applications", "Infrastructure")
SERVICE_USER = "aspm-orchestrator"
DT_TEAM = "Automation"
DT_PERMISSIONS = ("BOM_UPLOAD", "PROJECT_CREATION_UPLOAD", "VIEW_PORTFOLIO", "PORTFOLIO_MANAGEMENT")
SLA_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180}
# DefectDojo events that send mail to the administrators (system-wide notification settings)
DOJO_MAIL_EVENTS = ("scan_added", "sla_breach", "sla_breach_combined", "risk_acceptance_expiration")
DT_ALERTS = (
    # (rule name, scope, level, groups that must exist, optional groups tried first)
    ("ASPM administrators: vulnerabilities", "PORTFOLIO", "INFORMATIONAL",
     ["NEW_VULNERABILITY", "NEW_VULNERABLE_DEPENDENCY", "POLICY_VIOLATION", "BOM_PROCESSING_FAILED"]),
    ("ASPM administrators: system errors", "SYSTEM", "WARNING", ["ANALYZER_ERROR"]),
)


class BootstrapError(RuntimeError):
    pass


@dataclass
class Smtp:
    host: str
    port: int = 587
    security: str = "starttls"            # starttls | ssl | none
    user: str = ""
    password: str = ""
    sender: str = ""


@dataclass
class Result:
    env: dict[str, str] = field(default_factory=dict)      # KEY -> value, for the .env file
    notes: list[str] = field(default_factory=list)         # things that were done / skipped
    manual: list[str] = field(default_factory=list)        # things the person must do by hand


def make_password(length: int = 24) -> str:
    """Random password that satisfies typical policies (upper, lower, digit, symbol)."""
    sets = (string.ascii_uppercase, string.ascii_lowercase, string.digits, "-_.+*!")
    chars = [pysecrets.choice(s) for s in sets]
    pool = "".join(sets)
    chars += [pysecrets.choice(pool) for _ in range(max(length, 12) - len(chars))]
    pysecrets.SystemRandom().shuffle(chars)
    return "".join(chars)


class _Http:
    def __init__(self, base: str, session: Any = None, verify: bool = True, timeout: int = 60):
        self.base = base.rstrip("/")
        self.s = session or requests.Session()
        self.verify, self.timeout = verify, timeout

    def call(self, method: str, path: str, **kw) -> requests.Response:
        kw.setdefault("timeout", self.timeout)
        if not isinstance(self.s, requests.Session):          # fakes in tests
            return self.s.request(method, self.base + path, **kw)
        kw.setdefault("verify", self.verify)
        return self.s.request(method, self.base + path, **kw)


def _json(r: requests.Response) -> Any:
    try:
        return r.json()
    except ValueError:
        return None


def _wait(check: Callable[[], Optional[Any]], what: str, timeout_s: float, interval_s: float,
          sleep: Callable[[float], None], clock: Callable[[], float], say: Callable[[str], None]) -> Any:
    end = clock() + timeout_s
    last = ""
    n = 0
    while True:
        try:
            out = check()
            if out is not None:
                return out
            last = "not ready yet"
        except requests.RequestException as e:
            last = type(e).__name__
        n += 1
        if clock() >= end:
            raise BootstrapError(f"{what} did not become ready in time ({last}). "
                                 f"Check: docker compose logs")
        if n % 6 == 1:
            say(f"waiting for {what} ...")
        sleep(interval_s)


# ============================================================ DefectDojo
class DojoBootstrap:
    def __init__(self, url: str, session: Any = None, verify: bool = True):
        self.h = _Http(url, session, verify)

    def _auth(self, token: str) -> dict:
        return {"Authorization": f"Token {token}"}

    def login(self, user: str, password: str) -> Optional[str]:
        """Token, or None when the API is up but refuses the credentials, or is not ready."""
        r = self.h.call("POST", "/api/v2/api-token-auth/", json={"username": user, "password": password})
        if r.status_code == 200:
            return (_json(r) or {}).get("token")
        return None

    def wait_for_admin_token(self, user: str, password: str, timeout_s: float, interval_s: float,
                             sleep, clock, say) -> str:
        refused = {"n": 0}

        def check():
            r = self.h.call("POST", "/api/v2/api-token-auth/", json={"username": user, "password": password})
            if r.status_code == 200:
                return (_json(r) or {}).get("token")
            if r.status_code == 400:                  # the API answered: credentials refused
                refused["n"] += 1
                if refused["n"] >= 4:
                    raise BootstrapError(
                        f"DefectDojo refused the admin login for {user!r}. If you reinstalled but kept the old "
                        f"data volumes, the old admin password is still valid: use it, or remove the volumes "
                        f"(see docs/TROUBLESHOOTING.md).")
            return None                               # 5xx / 404 / not ready: keep waiting
        return _wait(check, "DefectDojo", timeout_s, interval_s, sleep, clock, say)

    def token_is_valid(self, token: str) -> bool:
        try:
            r = self.h.call("GET", "/api/v2/products/", headers=self._auth(token), params={"limit": 1})
        except requests.RequestException:
            return False
        return r.status_code == 200

    def _find(self, path: str, token: str, key: str, value: str, extra: Optional[dict] = None) -> Optional[dict]:
        params = {"limit": 100, key: value, **(extra or {})}
        r = self.h.call("GET", path, headers=self._auth(token), params=params)
        if r.status_code != 200:
            raise BootstrapError(f"GET {path} -> HTTP {r.status_code}")
        for row in (_json(r) or {}).get("results", []):
            if row.get(key) == value:
                return row
        return None

    def ensure_product_types(self, token: str, res: Result) -> None:
        for name in PRODUCT_TYPES:
            if self._find("/api/v2/product_types/", token, "name", name):
                res.notes.append(f"Dojo product type {name!r} already exists")
                continue
            r = self.h.call("POST", "/api/v2/product_types/", headers=self._auth(token),
                            json={"name": name, "description": f"Created by ASPM ({name})"})
            if r.status_code not in (200, 201):
                raise BootstrapError(f"cannot create product type {name!r}: HTTP {r.status_code} {r.text[:150]}")
            res.notes.append(f"Dojo product type {name!r} created")

    def _role_id(self, admin_token: str, role: str) -> Optional[int]:
        r = self.h.call("GET", "/api/v2/roles/", headers=self._auth(admin_token), params={"limit": 100})
        if r.status_code != 200:
            return None
        return next((x["id"] for x in (_json(r) or {}).get("results", []) if x.get("name") == role), None)

    def sync_service_role(self, admin_token: str, role: str, res: Result) -> None:
        """Make an EXISTING service account carry the requested global role (e.g. after the person turned asset management on)."""
        try:
            user = self._find("/api/v2/users/", admin_token, "username", SERVICE_USER)
            rid = self._role_id(admin_token, role)
            if not user or rid is None:
                raise BootstrapError("service account or role not found")
            r = self.h.call("GET", "/api/v2/global_roles/", headers=self._auth(admin_token), params={"user": user["id"], "limit": 10})
            rows = [x for x in ((_json(r) or {}).get("results", []) if r.status_code == 200 else []) if x.get("user") == user["id"]]
            if rows and rows[0].get("role") == rid:
                return
            if rows:
                w = self.h.call("PATCH", f"/api/v2/global_roles/{rows[0]['id']}/", headers=self._auth(admin_token), json={"role": rid})
            else:
                w = self.h.call("POST", "/api/v2/global_roles/", headers=self._auth(admin_token), json={"user": user["id"], "role": rid})
            if w.status_code not in (200, 201):
                raise BootstrapError(f"HTTP {w.status_code}")
            res.notes.append(f"Dojo service account now has the global role {role}")
        except (BootstrapError, requests.RequestException) as e:
            res.manual.append(f"Could not give the Dojo service account the role {role} ({e}): Configuration > Global Roles")

    def ensure_service_account(self, admin_token: str, existing_token: Optional[str], res: Result,
                               role: str = "Writer") -> Optional[str]:
        """Return the service account's API token (None when it could not be made)."""
        if existing_token and self.token_is_valid(existing_token):
            res.notes.append("Dojo service-account token from the previous install is still valid: kept")
            self.sync_service_role(admin_token, role, res)
            return existing_token
        role_id = self._role_id(admin_token, role)
        if role_id is None:
            raise BootstrapError(f"the role {role!r} was not found through /api/v2/roles/")

        password = make_password()
        user = self._find("/api/v2/users/", admin_token, "username", SERVICE_USER)
        if user is None:
            r = self.h.call("POST", "/api/v2/users/", headers=self._auth(admin_token), json={
                "username": SERVICE_USER, "password": password, "email": "aspm-orchestrator@localhost.invalid",
                "first_name": "ASPM", "last_name": "Orchestrator", "is_active": True, "is_superuser": False})
            if r.status_code not in (200, 201):
                raise BootstrapError(f"cannot create the service account: HTTP {r.status_code} {r.text[:200]}")
            user = _json(r) or {}
            res.notes.append(f"Dojo service account {SERVICE_USER!r} created")
        else:
            r = self.h.call("PATCH", f"/api/v2/users/{user['id']}/", headers=self._auth(admin_token),
                            json={"password": password})
            if r.status_code not in (200, 201):
                raise BootstrapError(
                    f"service account {SERVICE_USER!r} already exists and its password could not be reset "
                    f"(HTTP {r.status_code}). Delete that user in Dojo, or put its token in DOJO_TOKEN.")
            res.notes.append(f"Dojo service account {SERVICE_USER!r} existed: password rotated")

        r = self.h.call("POST", "/api/v2/global_roles/", headers=self._auth(admin_token),
                        json={"user": user["id"], "role": role_id})
        if r.status_code in (200, 201):
            res.notes.append(f"Dojo service account has the global role {role}")
        elif r.status_code == 400 and "already" in r.text.lower():
            res.notes.append("Dojo service account already had a global role")
        else:
            raise BootstrapError(f"cannot give the global role {role}: HTTP {r.status_code} {r.text[:200]}")

        token = self.login(SERVICE_USER, password)
        if not token:
            raise BootstrapError("the new service account cannot log in (password policy?)")
        return token

    def set_sla(self, token: str, res: Result) -> None:
        try:
            r = self.h.call("GET", "/api/v2/sla_configurations/", headers=self._auth(token), params={"limit": 10})
            rows = (_json(r) or {}).get("results", []) if r.status_code == 200 else []
            if not rows:
                raise BootstrapError("no SLA configuration found")
            row = next((x for x in rows if x.get("name") == "Default"), rows[0])
            p = self.h.call("PATCH", f"/api/v2/sla_configurations/{row['id']}/", headers=self._auth(token),
                            json=SLA_DAYS)
            if p.status_code not in (200, 201):
                raise BootstrapError(f"HTTP {p.status_code}")
            res.notes.append("Dojo SLA set to critical 7 / high 30 / medium 90 / low 180 days")
        except (BootstrapError, requests.RequestException) as e:
            res.manual.append(f"Dojo SLA could not be set automatically ({e}): Configuration > SLA "
                              f"Configuration: critical 7, high 30, medium 90, low 180 days")


    def configure_notifications(self, token: str, admin_emails: list, sender: str, res: Result) -> None:
        """Mail notifications to the administrators: account e-mail, system settings, system-wide events. Best effort."""
        if not admin_emails:
            res.manual.append("DefectDojo notifications: no administrator e-mail was given, so none were configured "
                              "(Configuration > System Settings > Email, and each user's Notifications)")
            return
        hdr = self._auth(token)
        try:
            # 1. the built-in admin account carries the first administrator address
            user = self._find("/api/v2/users/", token, "username", "admin")
            if user and user.get("email") != admin_emails[0]:
                r = self.h.call("PATCH", f"/api/v2/users/{user['id']}/", headers=hdr, json={"email": admin_emails[0]})
                if r.status_code not in (200, 201):
                    res.manual.append(f"DefectDojo: could not set the admin account e-mail (HTTP {r.status_code})")
            # 2. system settings: mail on, recipients of system notifications, sender
            r = self.h.call("GET", "/api/v2/system_settings/", headers=hdr)
            rows = (_json(r) or {}).get("results", []) if r.status_code == 200 else []
            if not rows:
                raise BootstrapError("system settings not readable")
            payload = {"enable_mail_notifications": True, "mail_notifications_to": ",".join(admin_emails)}
            if sender:
                payload["email_from"] = sender
            r = self.h.call("PATCH", f"/api/v2/system_settings/{rows[0]['id']}/", headers=hdr, json=payload)
            if r.status_code not in (200, 201):
                raise BootstrapError(f"system settings HTTP {r.status_code} {r.text[:120]}")
            # 3. system-wide notification events get the 'mail' channel (existing channels such as 'alert' are kept)
            r = self.h.call("GET", "/api/v2/notifications/", headers=hdr, params={"limit": 200})
            allrows = (_json(r) or {}).get("results", []) if r.status_code == 200 else []
            system = next((x for x in allrows if not x.get("user") and not x.get("product") and not x.get("template")), None)
            if system is None:
                body = {ev: ["mail", "alert"] for ev in DOJO_MAIL_EVENTS}
                c = self.h.call("POST", "/api/v2/notifications/", headers=hdr, json=body)
                if c.status_code not in (200, 201):
                    raise BootstrapError(f"system notifications HTTP {c.status_code} {c.text[:120]}")
            else:
                body = {}
                for ev in DOJO_MAIL_EVENTS:
                    if ev in system:
                        body[ev] = sorted(set(system.get(ev) or []) | {"mail"})
                if not body:
                    raise BootstrapError("no known notification events on the system-wide settings")
                c = self.h.call("PATCH", f"/api/v2/notifications/{system['id']}/", headers=hdr, json=body)
                if c.status_code not in (200, 201):
                    raise BootstrapError(f"system notifications HTTP {c.status_code} {c.text[:120]}")
            res.notes.append("DefectDojo mail notifications on for: " + ", ".join(admin_emails))
            res.manual.append("DefectDojo mail: send yourself a test (Configuration > System Settings, or import a scan) and, if "
                              "it is too chatty, trim the events in Configuration > Notifications (docs/POST_INSTALL.md)")
        except (BootstrapError, requests.RequestException) as e:
            res.manual.append(f"DefectDojo notifications could not be set automatically ({e}): Configuration > System Settings: "
                              f"enable mail notifications, 'Mail notifications to' = {','.join(admin_emails)}; then "
                              f"Configuration > Notifications: tick Mail for Scan added and SLA breach")


# ============================================================ Dependency-Track
class DTBootstrap:
    def __init__(self, url: str, session: Any = None, verify: bool = True):
        self.h = _Http(url, session, verify)

    def wait_ready(self, timeout_s, interval_s, sleep, clock, say) -> None:
        def check():
            r = self.h.call("GET", "/api/version")
            return True if r.status_code == 200 else None
        _wait(check, "Dependency-Track", timeout_s, interval_s, sleep, clock, say)

    def _login(self, user: str, password: str) -> tuple[Optional[str], str]:
        r = self.h.call("POST", "/api/v1/user/login", data={"username": user, "password": password})
        if r.status_code == 200:
            return r.text.strip(), ""
        return None, r.text or ""

    def admin_jwt(self, new_password: str, res: Result) -> str:
        jwt, _ = self._login("admin", new_password)
        if jwt:
            return jwt
        jwt, body = self._login("admin", "admin")            # fresh install: default credentials
        if jwt:
            # some versions let the default login through without forcing a change
            self._change_password(new_password)
        elif "FORCE_PASSWORD_CHANGE" in body.upper():
            self._change_password(new_password)
        else:
            raise BootstrapError(
                "cannot log in to Dependency-Track as 'admin'. If this is an existing installation, set "
                "DT_ADMIN_PASSWORD in .env to its current password and run ./setup.sh --reconfigure.")
        jwt, _ = self._login("admin", new_password)
        if not jwt:
            raise BootstrapError("Dependency-Track admin password change did not take effect")
        res.notes.append("Dependency-Track admin password changed from the default")
        return jwt

    def _change_password(self, new_password: str) -> None:
        r = self.h.call("POST", "/api/v1/user/forceChangePassword", data={
            "username": "admin", "password": "admin", "newPassword": new_password,
            "confirmPassword": new_password})
        if r.status_code not in (200, 204):
            raise BootstrapError(f"cannot change the Dependency-Track admin password: HTTP {r.status_code} {r.text[:150]}")

    @staticmethod
    def _bearer(jwt: str) -> dict:
        return {"Authorization": f"Bearer {jwt}"}

    def key_is_valid(self, key: str) -> bool:
        try:
            r = self.h.call("GET", "/api/v1/project", headers={"X-Api-Key": key}, params={"pageSize": 1})
        except requests.RequestException:
            return False
        return r.status_code == 200

    def ensure_automation_key(self, jwt: str, existing_key: Optional[str], res: Result) -> str:
        hdr = self._bearer(jwt)
        r = self.h.call("GET", "/api/v1/team", headers=hdr)
        if r.status_code != 200:
            raise BootstrapError(f"cannot list Dependency-Track teams: HTTP {r.status_code}")
        team = next((t for t in (_json(r) or []) if t.get("name") == DT_TEAM), None)
        if team is None:
            c = self.h.call("PUT", "/api/v1/team", headers=hdr, json={"name": DT_TEAM})
            if c.status_code not in (200, 201):
                raise BootstrapError(f"cannot create the team {DT_TEAM!r}: HTTP {c.status_code}")
            team = _json(c) or {}
            team.setdefault("permissions", [])
            res.notes.append(f"Dependency-Track team {DT_TEAM!r} created")
        have = {p.get("name") for p in (team.get("permissions") or [])}
        for perm in DT_PERMISSIONS:
            if perm in have:
                continue
            p = self.h.call("POST", f"/api/v1/permission/{perm}/team/{team['uuid']}", headers=hdr)
            if p.status_code not in (200, 304):
                raise BootstrapError(f"cannot grant {perm} to team {DT_TEAM!r}: HTTP {p.status_code}")
        res.notes.append(f"Dependency-Track team {DT_TEAM!r} has {', '.join(DT_PERMISSIONS)}")
        if existing_key and self.key_is_valid(existing_key):
            res.notes.append("Dependency-Track API key from the previous install is still valid: kept")
            return existing_key
        k = self.h.call("PUT", f"/api/v1/team/{team['uuid']}/key", headers=hdr)
        key = (_json(k) or {}).get("key") if k.status_code in (200, 201) else None
        if not key:
            raise BootstrapError(f"cannot create the API key: HTTP {k.status_code}")
        res.notes.append("Dependency-Track API key created")
        return key

    def enable_dojo_integration(self, jwt: str, dojo_url: str, dojo_token: str, res: Result) -> None:
        """Switch on DT's DefectDojo integration. Property names are discovered, not assumed."""
        hdr = self._bearer(jwt)
        manual = ("Dependency-Track > Administration > Integrations > DefectDojo: enable it and reimport, "
                  f"URL {dojo_url}, API key = your DOJO_TOKEN (see docs/POST_INSTALL.md)")
        try:
            r = self.h.call("GET", "/api/v1/configProperty", headers=hdr)
            props = [p for p in (_json(r) or []) if str(p.get("propertyName", "")).lower().startswith("defectdojo")] \
                if r.status_code == 200 else []
            if not props:
                raise BootstrapError("no DefectDojo integration properties found")
            wanted: dict[str, str] = {}
            for p in props:
                name, low = p["propertyName"], p["propertyName"].lower()
                if low.endswith("enabled"):
                    wanted[name] = "true"
                elif low.endswith("url"):
                    wanted[name] = dojo_url
                elif low.endswith("apikey"):
                    wanted[name] = dojo_token
            if not any(k.lower().endswith("url") for k in wanted) or not any(k.lower().endswith("apikey") for k in wanted):
                raise BootstrapError("unexpected integration property names")
            for p in props:
                if p["propertyName"] in wanted:
                    w = self.h.call("POST", "/api/v1/configProperty", headers=hdr, json={
                        "groupName": p["groupName"], "propertyName": p["propertyName"],
                        "propertyValue": wanted[p["propertyName"]]})
                    if w.status_code not in (200, 201):
                        raise BootstrapError(f"HTTP {w.status_code} on {p['propertyName']}")
            res.notes.append("Dependency-Track DefectDojo integration enabled")
            res.manual.append("Dependency-Track DefectDojo integration was switched on automatically: open "
                              "Administration > Integrations > DefectDojo once to confirm it shows enabled "
                              "(property names differ between DT versions).")
        except (BootstrapError, requests.RequestException) as e:
            res.manual.append(f"{manual} [automatic attempt failed: {e}]")


    # ---- shared helpers for DT configuration properties (group + name are separate fields in DT)
    def _props(self, jwt: str) -> list:
        r = self.h.call("GET", "/api/v1/configProperty", headers=self._bearer(jwt))
        if r.status_code != 200:
            raise BootstrapError(f"cannot read the configuration (HTTP {r.status_code})")
        return _json(r) or []

    def _set_prop(self, jwt: str, group: str, name: str, value: str) -> None:
        w = self.h.call("POST", "/api/v1/configProperty", headers=self._bearer(jwt),
                        json={"groupName": group, "propertyName": name, "propertyValue": value})
        if w.status_code not in (200, 201):
            raise BootstrapError(f"HTTP {w.status_code} while setting {group}/{name}")

    def configure_smtp(self, jwt: str, smtp: Smtp, res: Result) -> None:
        """Give Dependency-Track the same SMTP account as the rest of ASPM."""
        try:
            props = [p for p in self._props(jwt) if p.get("groupName") == "email"]
            by = {}
            for p in props:
                low = str(p.get("propertyName", "")).lower()
                for key, suffix in (("enabled", "smtp.enabled"), ("from", "from.address"), ("host", "server.hostname"),
                                    ("port", "server.port"), ("user", "smtp.username"), ("password", "smtp.password"),
                                    ("tls", "smtp.ssltls")):
                    if low.endswith(suffix):
                        by[key] = p["propertyName"]
            if not {"enabled", "host", "port"} <= set(by):
                raise BootstrapError("unexpected e-mail property names")
            values = {"enabled": "true", "host": smtp.host, "port": str(smtp.port),
                      "tls": "true" if smtp.security in ("starttls", "ssl") else "false"}
            if smtp.sender:
                values["from"] = smtp.sender
            if smtp.user:
                values["user"], values["password"] = smtp.user, smtp.password
            for key, val in values.items():
                if key in by:
                    self._set_prop(jwt, "email", by[key], val)
            res.notes.append(f"Dependency-Track e-mail set to {smtp.host}:{smtp.port} ({smtp.security})")
            res.manual.append("Dependency-Track e-mail: Administration > Configuration > Email shows the settings; its 'SSL/TLS' switch "
                              "means STARTTLS/TLS. Implicit SSL on port 465 may not be supported by your DT version: prefer 587 + STARTTLS")
        except (BootstrapError, requests.RequestException) as e:
            res.manual.append(f"Dependency-Track e-mail could not be set automatically ({e}): Administration > Configuration > Email: "
                              f"enable, host {smtp.host}, port {smtp.port}, user, password, SSL/TLS on for STARTTLS")

    def ensure_alerts(self, jwt: str, admin_emails: list, res: Result) -> None:
        """E-mail alerts to the administrators: new vulnerabilities / policy violations / failed uploads, and system errors."""
        if not admin_emails:
            res.manual.append("Dependency-Track alerts: no administrator e-mail was given, so none were created "
                              "(Administration > Notifications > Alerts)")
            return
        hdr = self._bearer(jwt)
        try:
            pr = self.h.call("GET", "/api/v1/notification/publisher", headers=hdr)
            pubs = (_json(pr) or []) if pr.status_code == 200 else []
            email_pub = next((x for x in pubs if "mail" in str(x.get("name", "")).lower()), None)
            if not email_pub:
                raise BootstrapError("the Email publisher was not found")
            rr = self.h.call("GET", "/api/v1/notification/rule", headers=hdr)
            existing = {x.get("name"): x for x in ((_json(rr) or []) if rr.status_code == 200 else [])}
            cfg = json.dumps({"destination": ",".join(admin_emails)})
            for name, scope, level, groups in DT_ALERTS:
                # Dependency-Track keeps only name, scope, level and publisher when a rule is CREATED (PUT). The alert types
                # (notifyOn), the e-mail destination and the enabled flag are saved by an UPDATE (POST), so we always do both.
                rule = existing.get(name)
                if rule is None:
                    c = self.h.call("PUT", "/api/v1/notification/rule", headers=hdr, json={
                        "name": name, "scope": scope, "notificationLevel": level, "publisher": {"uuid": email_pub["uuid"]}})
                    if c.status_code not in (200, 201):
                        raise BootstrapError(f"HTTP {c.status_code} creating alert {name!r}")
                    rule = _json(c) or {}
                    if not rule.get("uuid"):
                        raise BootstrapError(f"alert {name!r} created but no uuid returned")
                applied = None
                for attempt in (groups, groups[:2]):          # fall back to the core groups if a name is unknown to this version
                    body = dict(rule, name=name, scope=scope, notificationLevel=level, enabled=True, notifyOn=attempt,
                                publisher={"uuid": email_pub["uuid"]}, publisherConfig=cfg)
                    w = self.h.call("POST", "/api/v1/notification/rule", headers=hdr, json=body)
                    if w.status_code in (200, 201):
                        applied = attempt
                        break
                    if w.status_code not in (400, 422):
                        raise BootstrapError(f"HTTP {w.status_code} updating alert {name!r}")
                if applied is None:
                    raise BootstrapError(f"alert {name!r} refused by this Dependency-Track version")
                # read it back: a rule without destination or alert types is useless (DT marks the destination as required)
                vr = self.h.call("GET", "/api/v1/notification/rule", headers=hdr)
                saved = next((x for x in ((_json(vr) or []) if vr.status_code == 200 else []) if x.get("name") == name), {})
                if not set(applied) <= set(saved.get("notifyOn") or []) or ",".join(admin_emails) not in str(saved.get("publisherConfig", "")):
                    raise BootstrapError(f"alert {name!r} was sent but Dependency-Track did not keep the alert types or the destination")
            res.notes.append("Dependency-Track alerts created/updated for: " + ", ".join(admin_emails))
        except (BootstrapError, requests.RequestException) as e:
            res.manual.append(f"Dependency-Track alerts could not be created automatically ({e}): Administration > Notifications > Alerts > "
                              f"Create Alert: scope Portfolio, publisher Email, destination {','.join(admin_emails)}, groups New Vulnerability, "
                              f"New Vulnerable Dependency, Policy Violation")

    def enable_osv_all(self, jwt: str, res: Result) -> None:
        """Google OSV Advisories on, for every ecosystem this Dependency-Track offers."""
        try:
            target = next((p for p in self._props(jwt) if p.get("groupName") == "vuln-source"
                           and str(p.get("propertyName", "")).lower().endswith("google.osv.enabled")), None)
            if not target:
                raise BootstrapError("the Google OSV setting was not found")
            er = self.h.call("GET", "/api/v1/integration/osv/ecosystem", headers=self._bearer(jwt))
            eco = [e for e in ((_json(er) or []) if er.status_code == 200 else []) if isinstance(e, str) and e]
            if not eco:
                raise BootstrapError("the list of OSV ecosystems could not be fetched (does the DT container have Internet access?)")
            self._set_prop(jwt, "vuln-source", target["propertyName"], ";".join(sorted(set(eco))))
            res.notes.append(f"Dependency-Track: Google OSV Advisories enabled for {len(set(eco))} ecosystems")
            res.manual.append("Dependency-Track OSV: the first mirroring of all ecosystems downloads a lot of data (several GB, up to hours); "
                              "progress shows in the apiserver log. Untick ecosystems you do not use in Administration > Vulnerability Sources > Google OSV Advisories")
        except (BootstrapError, requests.RequestException) as e:
            res.manual.append(f"Google OSV could not be enabled automatically ({e}): Administration > Vulnerability Sources > "
                              f"Google OSV Advisories: enable it and tick all ecosystems")


# ============================================================ orchestration
@dataclass
class Options:
    dojo_url: str
    dojo_admin_user: str = "admin"
    dojo_admin_password: str = ""
    dojo_token: str = ""                  # existing token (previous install or external Dojo)
    service_account: bool = True
    service_role: str = "Writer"          # Writer = import scans; Maintainer = also create/edit assets (aspm assets add ...)
    dt_url: str = ""
    dt_admin_password: str = ""
    dt_token: str = ""                    # existing key (previous install)
    dojo_url_for_dt: str = ""             # how the DT container reaches Dojo
    dojo_verify_tls: bool = True
    smtp: Optional[Smtp] = None           # the SMTP account ASPM was given (also used for Dependency-Track)
    admin_emails: list = field(default_factory=list)
    osv_all: bool = True
    timeout_s: float = 1200
    interval_s: float = 10


def run_bootstrap(o: Options, dojo_session: Any = None, dt_session: Any = None,
                  sleep: Callable[[float], None] = time.sleep,
                  clock: Callable[[], float] = time.monotonic,
                  say: Callable[[str], None] = print) -> Result:
    res = Result()
    dojo_token = o.dojo_token
    if o.dojo_url:
        d = DojoBootstrap(o.dojo_url, dojo_session, o.dojo_verify_tls)
        if o.dojo_admin_password:
            say("DefectDojo: waiting for the API (the first start runs database migrations, 2-5 minutes) ...")
            admin_token = d.wait_for_admin_token(o.dojo_admin_user, o.dojo_admin_password,
                                                 o.timeout_s, o.interval_s, sleep, clock, say)
            d.ensure_product_types(admin_token, res)
            if o.service_account:
                try:
                    dojo_token = d.ensure_service_account(admin_token, o.dojo_token or None, res, o.service_role)
                except BootstrapError as e:
                    dojo_token = admin_token
                    res.manual.append(f"Could not create the least-privilege service account ({e}). The ADMIN token "
                                      f"is used instead: create the 'aspm-orchestrator' user (global role Writer) "
                                      f"and replace DOJO_TOKEN in .env (docs/POST_INSTALL.md)")
            else:
                dojo_token = admin_token
            d.set_sla(admin_token, res)
            if o.smtp or o.admin_emails:
                d.configure_notifications(admin_token, o.admin_emails, o.smtp.sender if o.smtp else "", res)
            res.env["DOJO_ADMIN_TOKEN"] = admin_token     # transient: setup.sh uses it for the smoke test, never stores it
        elif dojo_token:                                     # external Dojo: token only
            if not d.token_is_valid(dojo_token):
                raise BootstrapError("the DefectDojo token was rejected (wrong URL, token, or permissions)")
            try:
                d.ensure_product_types(dojo_token, res)
            except BootstrapError as e:
                res.manual.append(f"Create the Dojo product types 'Applications' and 'Infrastructure' by hand ({e})")
        if dojo_token:
            res.env["DOJO_TOKEN"] = dojo_token

    if o.dt_url:
        t = DTBootstrap(o.dt_url, dt_session)
        say("Dependency-Track: waiting for the API (the first start takes a few minutes) ...")
        t.wait_ready(o.timeout_s, o.interval_s, sleep, clock, say)
        if not o.dt_admin_password:
            raise BootstrapError("DT_ADMIN_PASSWORD is empty")
        jwt = t.admin_jwt(o.dt_admin_password, res)
        res.env["DT_TOKEN"] = t.ensure_automation_key(jwt, o.dt_token or None, res)
        if dojo_token and (o.dojo_url_for_dt or o.dojo_url):
            t.enable_dojo_integration(jwt, o.dojo_url_for_dt or o.dojo_url, dojo_token, res)
        if o.smtp:
            t.configure_smtp(jwt, o.smtp, res)
        else:
            res.manual.append("Dependency-Track e-mail was not configured (no SMTP server given): Administration > Configuration > Email")
        t.ensure_alerts(jwt, o.admin_emails, res)
        if o.osv_all:
            t.enable_osv_all(jwt, res)
    return res


def write_env_file(path: str, env: dict[str, str]) -> None:
    import os
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        for k, v in env.items():
            fh.write(f"{k}={v}\n")
