"""Bootstrap logic against in-memory fake DefectDojo / Dependency-Track servers."""
import json
import re

from aspm.bootstrap import (BootstrapError, Options, Result, make_password, run_bootstrap)


class Resp:
    def __init__(self, code=200, body=None, text=None):
        self.status_code = code
        self._b = body
        self.text = text if text is not None else (json.dumps(body) if body is not None else "")

    def json(self):
        if self._b is None:
            raise ValueError("no json")
        return self._b


class FakeDojo:
    def __init__(self, ready_after=0, admin_pw="Admin-pw-1", has_writer=True, global_role_ok=True):
        self.calls, self.ptypes, self.users, self.ready_after = [], [], {}, ready_after
        self.admin_pw, self.has_writer, self.global_role_ok = admin_pw, has_writer, global_role_ok
        self.sla = None

    def request(self, method, url, **kw):
        path = url.split("//", 1)[1].split("/", 1)[1]
        path = "/" + path
        self.calls.append((method, path))
        j = kw.get("json") or {}
        if path == "/api/v2/api-token-auth/":
            if self.ready_after > 0:
                self.ready_after -= 1
                return Resp(502)
            if j.get("username") == "admin" and j.get("password") == self.admin_pw:
                return Resp(200, {"token": "ADMINTOKEN"})
            u = self.users.get(j.get("username"))
            if u and u["password"] == j.get("password"):
                return Resp(200, {"token": "SVCTOKEN"})
            return Resp(400, {"non_field_errors": ["bad"]})
        if path.startswith("/api/v2/products/"):
            return Resp(200 if kw["headers"]["Authorization"] in ("Token SVCTOKEN", "Token ADMINTOKEN", "Token OLD") else 401, {"results": []})
        if path.startswith("/api/v2/product_types/"):
            if method == "GET":
                return Resp(200, {"results": [{"name": n} for n in self.ptypes]})
            self.ptypes.append(j["name"]); return Resp(201, j)
        if path.startswith("/api/v2/roles/"):
            return Resp(200, {"results": [{"id": 5, "name": "Writer"}] if self.has_writer else []})
        if path == "/api/v2/users/" and method == "GET":
            name = kw["params"].get("username")
            return Resp(200, {"results": [dict(id=9, username=name)] if name in self.users else []})
        if path == "/api/v2/users/" and method == "POST":
            self.users[j["username"]] = dict(password=j["password"], superuser=j["is_superuser"]); return Resp(201, {"id": 9})
        if path.startswith("/api/v2/users/9/") and method == "PATCH":
            self.users["aspm-orchestrator"]["password"] = j["password"]; return Resp(200, {})
        if path == "/api/v2/global_roles/":
            return Resp(201, {}) if self.global_role_ok else Resp(500, text="boom")
        if path == "/api/v2/sla_configurations/" and method == "GET":
            return Resp(200, {"results": [{"id": 1, "name": "Default"}]})
        if path.startswith("/api/v2/sla_configurations/1/"):
            self.sla = j; return Resp(200, {})
        return Resp(404)


def opts(**kw):
    base = dict(dojo_url="http://defectdojo:8080", dojo_admin_password="Admin-pw-1", interval_s=0.01, timeout_s=5)
    base.update(kw)
    return Options(**base)


def run(o, dojo=None, dt=None):
    t = {"now": 0.0}
    return run_bootstrap(o, dojo, dt, sleep=lambda s: t.__setitem__("now", t["now"] + 1),
                         clock=lambda: t["now"], say=lambda m: None)


def test_make_password_meets_typical_policy():
    for _ in range(50):
        p = make_password()
        assert len(p) >= 24 and re.search("[A-Z]", p) and re.search("[a-z]", p) and re.search("[0-9]", p) \
            and re.search(r"[-_.+*!]", p) and "'" not in p and "$" not in p


def test_dojo_full_bootstrap_creates_service_account_and_waits_for_readiness():
    d = FakeDojo(ready_after=3)
    res = run(opts(), d)
    assert res.env["DOJO_TOKEN"] == "SVCTOKEN"                    # least privilege, not the admin token
    assert sorted(d.ptypes) == ["Applications", "Infrastructure"]
    assert d.users["aspm-orchestrator"]["superuser"] is False
    assert d.sla == {"critical": 7, "high": 30, "medium": 90, "low": 180}
    assert not res.manual


def test_dojo_bootstrap_is_idempotent_and_keeps_a_valid_token():
    d = FakeDojo()
    run(opts(), d)
    n_users = len(d.users)
    res = run(opts(dojo_token="OLD"), d)                          # re-run with the token from last time
    assert res.env["DOJO_TOKEN"] == "OLD" and len(d.users) == n_users
    assert len(d.ptypes) == 2                                     # not created twice


def test_existing_service_account_gets_password_rotated():
    d = FakeDojo()
    run(opts(), d)
    res = run(opts(dojo_token="stale"), d)                        # token no longer valid
    assert res.env["DOJO_TOKEN"] == "SVCTOKEN"


def test_service_account_failure_falls_back_to_admin_token_with_manual_step():
    d = FakeDojo(global_role_ok=False)
    res = run(opts(), d)
    assert res.env["DOJO_TOKEN"] == "ADMINTOKEN"
    assert any("service account" in m for m in res.manual)


def test_wrong_admin_password_gives_a_clear_error():
    d = FakeDojo(admin_pw="other")
    try:
        run(opts(), d)
    except BootstrapError as e:
        assert "refused the admin login" in str(e)
    else:
        raise AssertionError("expected BootstrapError")


def test_never_ready_times_out():
    d = FakeDojo(ready_after=10_000)
    try:
        run(opts(timeout_s=30), d)
    except BootstrapError as e:
        assert "did not become ready" in str(e)
    else:
        raise AssertionError("expected BootstrapError")


def test_external_dojo_token_only():
    d = FakeDojo()
    res = run(Options(dojo_url="http://dojo.example", dojo_token="OLD"), d)
    assert res.env["DOJO_TOKEN"] == "OLD" and sorted(d.ptypes) == ["Applications", "Infrastructure"]
    try:
        run(Options(dojo_url="http://dojo.example", dojo_token="BAD"), FakeDojo())
    except BootstrapError as e:
        assert "rejected" in str(e)
    else:
        raise AssertionError("expected BootstrapError")


# ---------------------------------------------------------------- Dependency-Track
class FakeDT:
    def __init__(self, fresh=True, with_dojo_props=True):
        self.pw, self.fresh, self.perms, self.key_made = "admin", fresh, [], False
        self.with_dojo_props, self.props = with_dojo_props, {}
        self.changed = False

    def request(self, method, url, **kw):
        path = "/" + url.split("//", 1)[1].split("/", 1)[1]
        d = kw.get("data") or {}
        if path == "/api/version":
            return Resp(200, {"version": "4.14.4"})
        if path == "/api/v1/user/login":
            if d["password"] == self.pw and not (self.fresh and not self.changed):
                return Resp(200, text="JWT123")
            if d["password"] == "admin" and self.fresh and not self.changed:
                return Resp(401, text="FORCE_PASSWORD_CHANGE")
            return Resp(401, text="no")
        if path == "/api/v1/user/forceChangePassword":
            self.pw, self.changed = d["newPassword"], True; return Resp(200)
        if path == "/api/v1/team":
            return Resp(200, [{"uuid": "T1", "name": "Automation", "permissions": [{"name": p} for p in self.perms]}])
        if path.startswith("/api/v1/permission/"):
            self.perms.append(path.split("/")[4]); return Resp(200)
        if path == "/api/v1/team/T1/key":
            self.key_made = True; return Resp(201, {"key": "odt_NEWKEY"})
        if path == "/api/v1/project":
            return Resp(200 if kw["headers"].get("X-Api-Key") == "odt_OLD" else 401, [])
        if path == "/api/v1/configProperty" and method == "GET":
            if not self.with_dojo_props:
                return Resp(200, [])
            return Resp(200, [dict(groupName="integrations", propertyName=n, propertyValue="") for n in
                              ("defectdojo.enabled", "defectdojo.reimport.enabled", "defectdojo.url", "defectdojo.apiKey")])
        if path == "/api/v1/configProperty":
            self.props[kw["json"]["propertyName"]] = kw["json"]["propertyValue"]; return Resp(200)
        return Resp(404)


def test_dt_bootstrap_changes_default_password_grants_permissions_and_links_dojo():
    dt, d = FakeDT(), FakeDojo()
    res = run(opts(dt_url="http://dtrack:8080", dt_admin_password="New-pw-1", dojo_url_for_dt="http://defectdojo:8080"), d, dt)
    assert dt.pw == "New-pw-1" and res.env["DT_TOKEN"] == "odt_NEWKEY"
    assert set(dt.perms) == {"BOM_UPLOAD", "PROJECT_CREATION_UPLOAD", "VIEW_PORTFOLIO", "PORTFOLIO_MANAGEMENT"}
    assert dt.props["defectdojo.url"] == "http://defectdojo:8080" and dt.props["defectdojo.apiKey"] == "SVCTOKEN"
    assert dt.props["defectdojo.enabled"] == "true"


def test_dt_rerun_keeps_valid_key_and_does_not_recreate():
    dt, d = FakeDT(), FakeDojo()
    o = opts(dt_url="http://dtrack:8080", dt_admin_password="New-pw-1")
    run(o, d, dt)
    dt.key_made = False
    res = run(opts(dt_url="http://dtrack:8080", dt_admin_password="New-pw-1", dt_token="odt_OLD"), d, dt)
    assert res.env["DT_TOKEN"] == "odt_OLD" and not dt.key_made


def test_dt_unknown_integration_properties_become_a_manual_step():
    dt, d = FakeDT(with_dojo_props=False), FakeDojo()
    res = run(opts(dt_url="http://dtrack:8080", dt_admin_password="New-pw-1"), d, dt)
    assert res.env["DT_TOKEN"] and any("Integrations" in m for m in res.manual)


def test_dt_wrong_existing_admin_password_is_explained():
    dt = FakeDT(fresh=False); dt.pw = "someone-elses"
    try:
        run(opts(dojo_url="", dt_url="http://dtrack:8080", dt_admin_password="New-pw-1"), None, dt)
    except BootstrapError as e:
        assert "DT_ADMIN_PASSWORD" in str(e)
    else:
        raise AssertionError("expected BootstrapError")


# ================================================================ SMTP, admin e-mails, alerts, OSV
from aspm.bootstrap import Smtp                                                      # noqa: E402

SMTP = Smtp(host="smtp.gmail.com", port=587, security="starttls", user="me@gmail.com", password="pw", sender="aspm@example.com")
ADMINS = ["a@example.com", "b@example.com"]


class FakeDojo2(FakeDojo):
    def __init__(self, *a, with_notifications_row=True, settings_ok=True, **k):
        super().__init__(*a, **k)
        self.settings, self.admin_email, self.settings_ok = {}, "old@x.org", settings_ok
        self.notif = {"id": 4, "user": None, "product": None, "template": False,
                      "scan_added": ["alert"], "sla_breach": [], "sla_breach_combined": [], "risk_acceptance_expiration": ["alert"],
                      "other": []} if with_notifications_row else None
        self.created_notif = None

    def request(self, method, url, **kw):
        path = "/" + url.split("//", 1)[1].split("/", 1)[1]
        j = kw.get("json") or {}
        if path == "/api/v2/users/" and method == "GET" and kw["params"].get("username") == "admin":
            return Resp(200, {"results": [{"id": 1, "username": "admin", "email": self.admin_email}]})
        if path == "/api/v2/users/1/" and method == "PATCH":
            self.admin_email = j["email"]; return Resp(200, {})
        if path == "/api/v2/system_settings/" and method == "GET":
            return Resp(200, {"results": [{"id": 1}]})
        if path == "/api/v2/system_settings/1/" and method == "PATCH":
            if not self.settings_ok:
                return Resp(403, text="forbidden")
            self.settings.update(j); return Resp(200, {})
        if path == "/api/v2/notifications/" and method == "GET":
            return Resp(200, {"results": [self.notif] if self.notif else []})
        if path == "/api/v2/notifications/" and method == "POST":
            self.created_notif = j; return Resp(201, {})
        if path == "/api/v2/notifications/4/" and method == "PATCH":
            self.notif.update(j); return Resp(200, {})
        return super().request(method, url, **kw)


def test_dojo_notifications_go_to_the_admins_and_keep_existing_channels():
    d = FakeDojo2()
    res = run(opts(smtp=SMTP, admin_emails=ADMINS), d)
    assert d.settings == {"enable_mail_notifications": True, "mail_notifications_to": "a@example.com,b@example.com",
                          "email_from": "aspm@example.com"}
    assert d.admin_email == "a@example.com"                      # the built-in admin carries the first address
    assert d.notif["scan_added"] == ["alert", "mail"] and "mail" in d.notif["sla_breach"]
    assert d.notif["other"] == []                                 # events we did not choose are untouched
    assert any("notifications on for" in n for n in res.notes)


def test_dojo_notifications_created_when_no_system_row_exists():
    d = FakeDojo2(with_notifications_row=False)
    run(opts(smtp=SMTP, admin_emails=ADMINS), d)
    assert d.created_notif and "mail" in d.created_notif["scan_added"]


def test_dojo_notifications_failure_becomes_a_manual_step_not_an_error():
    d = FakeDojo2(settings_ok=False)
    res = run(opts(smtp=SMTP, admin_emails=ADMINS), d)
    assert res.env["DOJO_TOKEN"] and any("notifications could not be set" in m and "a@example.com" in m for m in res.manual)


def test_no_admin_email_skips_notifications_with_a_note():
    d = FakeDojo2()
    res = run(opts(smtp=SMTP, admin_emails=[]), d)
    assert d.settings == {} and any("no administrator e-mail" in m for m in res.manual)


class FakeDT2(FakeDT):
    ECOS = ["Go", "Maven", "npm", "PyPI", "crates.io", "Debian", "Alpine"]

    def __init__(self, *a, eco_ok=True, email_props=True, osv_prop=True, bad_group=None, **k):
        super().__init__(*a, **k)
        self.cfg, self.rules, self.eco_ok, self.bad_group = {}, {}, eco_ok, bad_group
        self.email_props, self.osv_prop = email_props, osv_prop

    def request(self, method, url, **kw):
        path = "/" + url.split("//", 1)[1].split("/", 1)[1]
        j = kw.get("json") or {}
        if path == "/api/v1/configProperty" and method == "GET":
            base = super().request(method, url, **kw).json()
            extra = []
            if self.email_props:
                extra += [dict(groupName="email", propertyName=n, propertyValue="") for n in
                          ("smtp.enabled", "smtp.from.address", "smtp.prefix", "smtp.server.hostname", "smtp.server.port",
                           "smtp.username", "smtp.password", "smtp.ssltls", "smtp.trustcert")]
            if self.osv_prop:
                extra += [dict(groupName="vuln-source", propertyName="google.osv.enabled", propertyValue="")]
            return Resp(200, base + extra)
        if path == "/api/v1/configProperty" and method == "POST":
            self.cfg[(j["groupName"], j["propertyName"])] = j["propertyValue"]
            return super().request(method, url, **kw)
        if path == "/api/v1/integration/osv/ecosystem":
            return Resp(200, self.ECOS) if self.eco_ok else Resp(500)
        if path == "/api/v1/notification/publisher":
            return Resp(200, [{"name": "Slack", "uuid": "P0"}, {"name": "Email", "uuid": "P1"}])
        if path == "/api/v1/notification/rule" and method == "GET":
            return Resp(200, list(self.rules.values()))
        if path == "/api/v1/notification/rule" and method == "PUT":
            # like the real Dependency-Track: CREATE keeps only name, scope, level and publisher
            uuid = f"R{len(self.rules) + 1}"
            self.rules[j["name"]] = {"uuid": uuid, "name": j["name"], "scope": j["scope"], "notificationLevel": j["notificationLevel"],
                                     "publisher": j["publisher"], "enabled": False, "notifyOn": [], "publisherConfig": None}
            return Resp(200, self.rules[j["name"]])
        if path == "/api/v1/notification/rule" and method == "POST":
            if self.bad_group and self.bad_group in j["notifyOn"]:
                return Resp(400, text="unknown group")
            cur = next((r for r in self.rules.values() if r["uuid"] == j.get("uuid")), None)
            if cur is None:
                return Resp(404)
            cur.update({k: j[k] for k in ("enabled", "notifyOn", "publisherConfig", "notificationLevel") if k in j})
            return Resp(200, cur)
        return super().request(method, url, **kw)


def run_dt(dt, **kw):
    o = opts(dt_url="http://dtrack:8080", dt_admin_password="New-pw-1", dojo_url_for_dt="http://defectdojo:8080", **kw)
    return run(o, FakeDojo2(), dt)


def test_dt_gets_the_same_smtp_account():
    dt = FakeDT2()
    run_dt(dt, smtp=SMTP, admin_emails=ADMINS)
    assert dt.cfg[("email", "smtp.server.hostname")] == "smtp.gmail.com"
    assert dt.cfg[("email", "smtp.server.port")] == "587"
    assert dt.cfg[("email", "smtp.username")] == "me@gmail.com" and dt.cfg[("email", "smtp.password")] == "pw"
    assert dt.cfg[("email", "smtp.from.address")] == "aspm@example.com"
    assert dt.cfg[("email", "smtp.enabled")] == "true" and dt.cfg[("email", "smtp.ssltls")] == "true"
    assert ("email", "smtp.trustcert") not in dt.cfg              # never weaken certificate checks


def test_dt_smtp_without_encryption_and_without_login():
    dt = FakeDT2()
    run_dt(dt, smtp=Smtp(host="relay.local", port=25, security="none", sender="x@y.z"), admin_emails=ADMINS)
    assert dt.cfg[("email", "smtp.ssltls")] == "false"
    assert ("email", "smtp.username") not in dt.cfg and ("email", "smtp.password") not in dt.cfg


def test_dt_alert_rules_are_created_with_the_admin_destination_and_are_idempotent():
    dt = FakeDT2()
    run_dt(dt, smtp=SMTP, admin_emails=ADMINS)
    vuln = dt.rules["ASPM administrators: vulnerabilities"]
    assert vuln["scope"] == "PORTFOLIO" and "NEW_VULNERABILITY" in vuln["notifyOn"] and vuln["publisher"]["uuid"] == "P1"
    assert json.loads(vuln["publisherConfig"]) == {"destination": "a@example.com,b@example.com"}
    assert dt.rules["ASPM administrators: system errors"]["scope"] == "SYSTEM"
    n = len(dt.rules)
    run_dt(dt, smtp=SMTP, admin_emails=["only@example.com"])      # second run: same rules, updated destination
    assert len(dt.rules) == n
    assert json.loads(dt.rules["ASPM administrators: vulnerabilities"]["publisherConfig"])["destination"] == "only@example.com"


def test_dt_alert_group_unknown_to_this_version_falls_back_to_core_groups():
    dt = FakeDT2(bad_group="POLICY_VIOLATION")
    run_dt(dt, smtp=SMTP, admin_emails=ADMINS)
    assert dt.rules["ASPM administrators: vulnerabilities"]["notifyOn"] == ["NEW_VULNERABILITY", "NEW_VULNERABLE_DEPENDENCY"]


def test_dt_osv_is_enabled_for_every_available_ecosystem():
    dt = FakeDT2()
    res = run_dt(dt, smtp=SMTP, admin_emails=ADMINS)
    assert dt.cfg[("vuln-source", "google.osv.enabled")] == ";".join(sorted(FakeDT2.ECOS))
    assert any("7 ecosystems" in n for n in res.notes)
    assert any("several GB" in m for m in res.manual)             # honest about the download size


def test_dt_osv_failure_is_a_manual_step():
    dt = FakeDT2(eco_ok=False)
    res = run_dt(dt, smtp=SMTP, admin_emails=ADMINS)
    assert ("vuln-source", "google.osv.enabled") not in dt.cfg
    assert any("Google OSV could not be enabled" in m for m in res.manual)
    dt2 = FakeDT2()
    res2 = run_dt(dt2, smtp=SMTP, admin_emails=ADMINS, osv_all=False)
    assert ("vuln-source", "google.osv.enabled") not in dt2.cfg


def test_dt_smtp_with_unknown_property_names_is_a_manual_step():
    dt = FakeDT2(email_props=False)
    res = run_dt(dt, smtp=SMTP, admin_emails=ADMINS)
    assert any("e-mail could not be set automatically" in m for m in res.manual) and dt.rules      # alerts still created


def test_alert_rules_really_have_destination_and_alert_types_after_create_then_update():
    """Regression: DT's create (PUT) drops notifyOn/publisherConfig/enabled; they must be saved by an update (POST)."""
    dt = FakeDT2()
    res = run_dt(dt, smtp=SMTP, admin_emails=ADMINS)
    for r in dt.rules.values():
        assert r["enabled"] is True and r["notifyOn"] and json.loads(r["publisherConfig"])["destination"] == "a@example.com,b@example.com"
    assert not any("alerts could not be created" in m for m in res.manual)


def test_alert_not_kept_by_dt_is_reported_not_hidden():
    class Forgetful(FakeDT2):
        def request(self, method, url, **kw):
            r = super().request(method, url, **kw)
            if url.endswith("/api/v1/notification/rule") and method == "POST":
                for rule in self.rules.values():
                    rule["publisherConfig"] = None                # DT silently ignores the destination
            return r
    res = run_dt(Forgetful(), smtp=SMTP, admin_emails=ADMINS)
    assert any("did not keep the alert types or the destination" in m for m in res.manual)


# ================================================================ service account role (asset management from the CLI)
class FakeDojo3(FakeDojo2):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.global_roles = {}                       # user id -> role id
        self.role_ids = {"Writer": 5, "Maintainer": 6}

    def request(self, method, url, **kw):
        path = "/" + url.split("//", 1)[1].split("/", 1)[1]
        j = kw.get("json") or {}
        if path == "/api/v2/roles/":
            return Resp(200, {"results": [{"id": i, "name": n} for n, i in self.role_ids.items()]})
        if path == "/api/v2/global_roles/" and method == "POST":
            self.global_roles[j["user"]] = j["role"]; return Resp(201, {})
        if path == "/api/v2/global_roles/" and method == "GET":
            u = kw["params"]["user"]
            return Resp(200, {"results": [{"id": 77, "user": u, "role": self.global_roles[u]}] if u in self.global_roles else []})
        if path == "/api/v2/global_roles/77/" and method == "PATCH":
            (u,) = self.global_roles; self.global_roles[u] = j["role"]; return Resp(200, {})
        return super().request(method, url, **kw)


def test_service_account_gets_the_requested_role():
    d = FakeDojo3()
    run(opts(service_role="Maintainer"), d)
    assert d.global_roles == {9: 6}                              # Maintainer
    d2 = FakeDojo3()
    run(opts(), d2)
    assert d2.global_roles == {9: 5}                             # default stays least-privilege (Writer)


def test_an_existing_writer_account_is_promoted_when_asset_management_is_turned_on_later():
    d = FakeDojo3()
    run(opts(), d)                                               # first install: Writer
    assert d.global_roles == {9: 5}
    res = run(opts(dojo_token="OLD", service_role="Maintainer"), d)   # re-run with the saved token
    assert d.global_roles == {9: 6} and res.env["DOJO_TOKEN"] == "OLD"
    assert any("now has the global role Maintainer" in n for n in res.notes)


def test_role_promotion_failure_is_a_manual_step_not_an_error():
    d = FakeDojo3()
    run(opts(), d)
    d.role_ids = {"Writer": 5}                                   # this Dojo has no 'Maintainer' role
    res = run(opts(dojo_token="OLD", service_role="Maintainer"), d)
    assert res.env["DOJO_TOKEN"] == "OLD" and any("Global Roles" in m for m in res.manual)
