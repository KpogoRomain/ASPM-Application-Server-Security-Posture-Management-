"""SOURCE of contracts/openapi.yaml and contracts/events.schema.json (edit here, then regenerate).

  python contracts/tools/gen_contracts.py contracts
  cd frontend && npx openapi-typescript ../contracts/openapi.yaml -o src/types/api.ts
  python contracts/check_conformance.py --app

Needs: pyyaml.  Reads permissions.json and errors.json from the given folder."""
import json
import sys
from pathlib import Path

import yaml

OUT = Path(sys.argv[1])
PERMS = json.loads((OUT / "permissions.json").read_text())
PERM_STATUS = {p["id"]: p["status"] for p in PERMS["permissions"]}
ERRS = json.loads((OUT / "errors.json").read_text())
SCAN_ERROR_CODES = ERRS["scan_error_codes"]
CONTRACT_VERSION = "1.2.6"


# ------------------------------------------------------------------ helpers
def R(name):
    return {"$ref": f"#/components/schemas/{name}"}


def s(type_, **kw):
    return {"type": type_, **kw}


def nullable(schema):
    return {**schema, "nullable": True}


STR, INT, BOOL = s("string"), s("integer"), s("boolean")
DT = s("string", format="date-time")
NSTR, NINT, NDT = nullable(STR), nullable(INT), nullable(DT)


def arr(items, **kw):
    return {"type": "array", "items": items, **kw}


def obj(props, required=None, **kw):
    o = {"type": "object", "properties": props, "additionalProperties": False, **kw}
    if required is None:
        required = [k for k, v in props.items() if not v.get("x-optional")]
    if required:
        o["required"] = required
    for v in props.values():
        v.pop("x-optional", None)
    return o


def opt(schema):
    return {**schema, "x-optional": True}


def env_of(inner, meta="Meta"):
    return obj({"data": inner, "meta": R(meta)}, ["data", "meta"])


def list_env(item):
    return env_of(arr(item), "ListMeta")


def resp(desc, schema=None, content_type="application/json"):
    r = {"description": desc}
    if schema is not None:
        r["content"] = {content_type: {"schema": schema}}
    return r


def err(name):
    return {"$ref": f"#/components/responses/{name}"}


# ------------------------------------------------------------------ events
ENV = s("string", enum=["production", "preproduction"])
STAGES = ["initializing", "running", "processing", "importing", "enriching", "uploading_sbom"]
EVENT_TYPES = {
    "scan.requested": obj({"asset": STR, "scanner": STR, "profile": STR,
                           "environment": ENV, "target": STR}),
    "scan.queued": obj({"reason": STR}),
    "scan.stage_changed": obj({"stage": s("string", enum=STAGES), "message": NSTR}),
    "scan.log_appended": obj({"offset": INT, "length": INT}),
    "scan.completed": obj({"status": s("string", enum=["completed"]), "findings_total": NINT,
                           "dojo_test_id": NSTR}),
    "scan.failed": obj({"status": s("string", enum=["failed"]), "stage": NSTR,
                        "error_code": nullable(s("string", enum=SCAN_ERROR_CODES)),
                        "error": s("string", maxLength=500), "reason": opt(STR)},
                       ["status", "stage", "error_code", "error"]),
}


def job_event_schema():
    variants = []
    for et, data in EVENT_TYPES.items():
        variants.append(obj({
            "event_id": STR, "event_type": s("string", enum=[et]), "occurred_at": DT,
            "job_id": s("string", pattern="^(req|run)-[0-9]+$"),
            "sequence": s("integer", minimum=1), "data": data},
            ["event_id", "event_type", "occurred_at", "job_id", "sequence", "data"]))
    return {"oneOf": variants}


# ------------------------------------------------------------------ schemas
SEV = s("string", enum=["critical", "high", "medium", "low", "info"])
PRIO = s("string", enum=["p1", "p2", "p3", "p4", "p5"])
ENV = s("string", enum=["production", "preproduction"])
SCAN_STATUS = s("string", enum=["requested", "queued", "running", "completed", "failed", "cancelled"])
LOGIN_STATE = s("string", enum=["authenticated", "mfa_required", "mfa_enrollment_required",
                                "password_change_required"])
SOURCE = s("string", enum=["defectdojo", "dependency_track", "wazuh"])
DEP_SEV = s("string", enum=["critical", "high", "medium", "low", "info", "unassigned"])
HEALTH_ID = s("string", enum=["defectdojo", "dependency_track", "wazuh", "docker", "gvm", "smtp",
                              "feeds", "state_db"])
TARGETS = obj({"prod_url": NSTR, "preprod_url": NSTR, "repo": NSTR, "repo_ref": STR,
               "images": arr(STR), "hosts": arr(STR), "servers": arr(STR), "wazuh_agents": arr(STR)})
SCHEDULE_ENTRY_IN_ASSET = obj({"tool": STR, "profile": STR, "environment": ENV, "target_field": STR,
                               "every": STR})

SCHEMAS = {
    "Meta": obj({"request_id": STR, "sources": opt({"type": "object", "additionalProperties": R("SourceStatus")}),
                 "partial": opt(BOOL), "aggregation": opt(s("string", enum=["per_origin", "unique_cve_per_asset"]))},
                ["request_id"]),
    "ListMeta": obj({"request_id": STR, "page": INT, "page_size": INT, "total": INT,
                     "sources": opt({"type": "object", "additionalProperties": R("SourceStatus")}),
                     "partial": opt(BOOL),
                     "aggregation": opt(s("string", enum=["per_origin", "unique_cve_per_asset"]))},
                    ["request_id", "page", "page_size", "total"]),
    "SourceStatus": obj({"status": s("string", enum=["ok", "unavailable"]), "error": opt(STR)}, ["status"]),
    "Error": obj({"error": obj({"code": s("string", enum=[e["code"] for e in ERRS["api_errors"]]),
                                "message": STR, "details": arr(s("object", additionalProperties=True)),
                                "request_id": STR})}),
    # ---- system
    "SystemInfo": obj({"api_version": STR, "contract_version": STR, "orchestrator_schema_version": NINT,
                       "timezone": STR,
                       "features": obj({"scan_cancel": BOOL, "findings_triage": BOOL, "reports_send": BOOL})}),
    # ---- auth
    "LoginState": LOGIN_STATE,
    "StateData": obj({"state": LOGIN_STATE}),
    "Me": obj({"id": STR, "username": STR, "display_name": STR, "active": BOOL, "mfa_enabled": BOOL,
               "roles": arr(STR), "permissions": arr(STR), "state": LOGIN_STATE,
               "session_expires_at": NDT}),
    "LoginRequest": obj({"username": STR, "password": s("string", format="password")}),
    "MfaVerifyRequest": {"oneOf": [obj({"code": s("string", pattern="^[0-9]{6}$")}),
                                   obj({"recovery_code": STR})]},
    "MfaEnrollStart": obj({"otpauth_uri": STR, "secret_b32": STR, "qr_svg": STR}),
    "MfaEnrollConfirmRequest": obj({"code": s("string", pattern="^[0-9]{6}$")}),
    "RecoveryCodes": obj({"recovery_codes": arr(STR)}),
    "PasswordChangeRequest": obj({"current_password": s("string", format="password"),
                                  "new_password": s("string", format="password")}),
    "BootstrapRequest": obj({"setup_token": opt(s("string", description="PENDING OWNER APPROVAL "
                                                  "(CHANGELOG 1.1.1 item 6). Required once approved.")),
                             "username": STR, "password": s("string", format="password"),
                             "display_name": opt(STR)}, ["username", "password"]),
    "Session": obj({"id": STR, "created_at": DT, "last_seen_at": DT, "expires_at": DT,
                    "user_agent": NSTR, "source_ip": NSTR, "current": BOOL}),
    # ---- users, roles
    "User": obj({"id": STR, "username": STR, "display_name": STR, "active": BOOL, "mfa_enabled": BOOL,
                 "roles": arr(STR, description="Role ids. A role's id equals its name."), "created_at": DT, "last_login_at": NDT}),
    "UserCreate": obj({"username": STR, "display_name": STR,
                       "initial_password": s("string", format="password"),
                       "roles": arr(STR, description="Role ids (= role names).")}),
    "UserUpdate": obj({"display_name": opt(STR), "active": opt(BOOL), "roles": opt(arr(STR))}, []),
    "Role": obj({"id": STR, "name": STR, "description": STR, "permissions": arr(STR), "system": BOOL}),
    "RoleWrite": obj({"name": STR, "description": opt(STR), "permissions": arr(STR)},
                     ["name", "permissions"]),
    "Permission": obj({"id": STR, "status": s("string", enum=["active", "reserved"]), "note": opt(STR)},
                      ["id", "status"]),
    # ---- audit
    "AuditEvent": obj({"id": STR, "occurred_at": DT, "actor_id": NSTR, "actor_username": NSTR,
                       "action": STR, "resource_type": STR, "resource_id": NSTR,
                       "outcome": s("string", enum=["success", "failure", "denied"]),
                       "request_id": STR, "source_ip": NSTR,
                       "metadata": s("object", additionalProperties=True)}),
    # ---- assets
    "Asset": obj({"id": STR, "external_id": STR, "name": STR,
                  "type": s("string", enum=["application", "server"]), "kind": s("string", enum=["app", "server"]),
                  "product_type": STR, "criticality": STR, "criticality_weight": INT, "tags": arr(STR),
                  "targets": TARGETS, "tool_options": s("object", additionalProperties=True),
                  "has_credential": BOOL, "status": s("string", enum=["active", "paused", "invalid"]),
                  "environments": arr(ENV), "schedule": arr(SCHEDULE_ENTRY_IN_ASSET),
                  "authorization": nullable(obj({"ref": STR, "expires": s("string", format="date")})),
                  "errors": arr(STR), "warnings": arr(STR), "last_scan_at": NDT, "next_scan_at": NDT,
                  "source": s("string", enum=["defectdojo"]), "synced_at": NDT}),
    "AssetCreate": obj({"name": STR, "kind": s("string", enum=["app", "server"]),
                        "criticality": s("string", enum=["very high", "high", "medium", "low", "very low"]),
                        "prod_url": opt(STR), "preprod_url": opt(STR), "repo": opt(STR), "repo_ref": opt(STR),
                        "images": opt(arr(STR)), "hosts": opt(arr(STR)), "servers": opt(arr(STR)),
                        "wazuh_agent": opt(STR),
                        "scans": opt(arr(STR, description="Tool NAMES such as nuclei or trivy. The server writes the tags scan:<tool>."))},
                       ["name", "kind", "criticality"]),
    "AssetUpdate": obj({"prod_url": opt(STR), "preprod_url": opt(STR), "repo": opt(STR), "repo_ref": opt(STR),
                        "wazuh_agent": opt(STR), "add_images": opt(arr(STR)), "remove_images": opt(arr(STR)),
                        "add_hosts": opt(arr(STR)), "remove_hosts": opt(arr(STR)),
                        "add_servers": opt(arr(STR)), "remove_servers": opt(arr(STR)),
                        "criticality": opt(STR),
                        "cadence": opt({"type": "object", "additionalProperties": NSTR,
                                        "description": "tool -> duration: a whole number then m, h or d (30m, 12h, 7d); null removes the override"})},
                       []),
    "AssetScanTags": obj({"add": opt(arr(STR, description="Tool NAMES (nuclei, trivy, ...), not tags.")),
                          "remove": opt(arr(STR, description="Tool NAMES (nuclei, trivy, ...), not tags."))}, []),
    # ---- findings and dependencies
    "Finding": obj({"id": STR, "external_id": STR, "source": s("string", enum=["defectdojo"]),
                    "origin": STR, "title": STR, "description": NSTR, "severity": SEV,
                    "original_severity": nullable(SEV), "priority": nullable(PRIO),
                    "status": s("string", enum=["active", "mitigated", "false_positive", "risk_accepted",
                                                "out_of_scope", "duplicate"]),
                    "asset": obj({"id": STR, "name": STR}),
                    "environment": nullable(ENV),
                    "engagement": obj({"id": STR, "name": STR}), "test_id": NSTR, "component": NSTR,
                    "cve": arr(STR),
                    "epss_score": nullable(s("number")), "epss_percentile": nullable(s("number")),
                    "known_exploited": BOOL, "kev_date": nullable(s("string", format="date")),
                    "first_seen": NDT, "last_seen": NDT, "remediation": NSTR, "source_url": NSTR,
                    "retrieved_at": DT}),
    "DependencyProject": obj({"uuid": STR, "name": STR, "version": NSTR, "asset_id": NSTR,
                              "last_bom_import": NDT,
                              "metrics": obj({"critical": INT, "high": INT, "medium": INT, "low": INT,
                                              "unassigned": INT, "components": INT}),
                              "source_url": NSTR, "retrieved_at": DT}),
    "DependencyComponent": obj({"uuid": STR, "name": STR, "version": NSTR, "purl": NSTR,
                                "vulnerability_count": INT, "retrieved_at": DT}),
    "DependencyVulnerability": obj({
        "id": STR, "source": s("string", enum=["dependency_track"]),
        "project": obj({"uuid": STR, "name": STR, "version": NSTR, "asset_id": NSTR}),
        "component": obj({"uuid": STR, "name": STR, "version": NSTR, "purl": NSTR}),
        "vulnerability": obj({"id": STR, "source": STR, "severity": DEP_SEV, "cvss": nullable(s("number"))}),
        "analysis_state": STR, "source_url": NSTR, "retrieved_at": DT}),
    # ---- scans
    "Scan": obj({"id": s("string", pattern="^(req|run)-[0-9]+$"), "run_id": NINT,
                 "trigger": s("string", enum=["user", "scheduler", "cli"]), "asset_id": STR, "scanner": STR,
                 "profile": STR, "environment": ENV, "target": STR, "requested_by": NSTR,
                 "requested_at": DT, "status": SCAN_STATUS,
                 "stage": nullable(s("string", description="Free label. Known values: requested, queued, "
                                     + ", ".join(STAGES) + ". Clients must render unknown values as text.")),
                 "queue_reason": NSTR, "progress": nullable(s("number")),
                 "started_at": NDT, "updated_at": NDT, "finished_at": NDT, "attempt": INT, "exit_code": NINT,
                 "error": nullable(obj({"code": s("string", enum=SCAN_ERROR_CODES), "message": STR})),
                 "result": obj({"dojo_test_id": NSTR, "findings_total": NINT})}),
    "ScanRequest": obj({"asset_id": STR, "scanner": STR, "profile": STR, "target": opt(STR)},
                       ["asset_id", "scanner", "profile"]),
    "ScanTool": obj({"tool": STR, "runner": s("string", enum=["docker", "gmp", "http_pull"]),
                     "profiles": arr(obj({"name": STR, "environment": ENV, "applies_to": STR}))}),
    "ScanLogChunk": obj({"text": STR, "next_offset": INT, "complete": BOOL}),
    "JobEvent": job_event_schema(),
    # ---- schedules
    "ScheduleEntry": obj({"asset_id": STR, "tool": STR, "profile": STR, "environment": ENV, "target": STR,
                          "every": STR, "last_success_at": NDT, "next_due_at": NDT,
                          "decision": s("string", enum=["run", "wait", "skip"]), "reason": STR,
                          "consecutive_failures": INT}),
    "ScheduleUpdate": obj({"every": nullable(s("string", description="duration like 12h or 7d; null removes "
                                                                      "the override"))}),
    # ---- dashboard, monitoring
    "DashboardSummary": obj({
        "findings": nullable(obj({"open_total": INT,
                         "by_priority": obj({"p1": INT, "p2": INT, "p3": INT, "p4": INT, "p5": INT,
                                             "unprioritized": INT}),
                         "by_severity": obj({"critical": INT, "high": INT, "medium": INT, "low": INT,
                                             "info": INT}),
                         "known_exploited": INT})),
        "assets": obj({"total": INT, "active": INT, "paused": INT, "invalid": INT}),
        "scans_7d": obj({"completed": INT, "failed": INT, "running": INT}),
        "stale_coverage": INT, "integrations": arr(R("IntegrationHealth"))}),
    "MonitoringSummary": obj({
        "agents": nullable(obj({"total": INT, "active": INT, "disconnected": INT})),
        "vulnerabilities": nullable(obj({"critical": INT, "high": INT, "medium": INT, "low": INT}))}),
    "MonitoringAgent": obj({"id": STR, "name": STR, "status": STR, "ip": NSTR, "os": NSTR,
                            "last_keepalive": NDT, "category": s("string", enum=["agent"])}),
    "MonitoringVulnerability": obj({"agent_id": STR, "agent_name": STR, "cve": STR, "severity": SEV,
                                    "package": NSTR, "detected_at": NDT,
                                    "category": s("string", enum=["vulnerability"])}),
    # ---- reports, commands
    "ReportFile": obj({"id": STR, "period_kind": s("string", enum=["quarter", "month", "90d"]),
                       "period_start": s("string", format="date"), "period_end": s("string", format="date"),
                       "language": s("string", enum=["en", "fr"]), "format": s("string", enum=["pdf", "html"]),
                       "size_bytes": INT, "created_at": DT, "sample": BOOL}),
    "ReportGenerateRequest": obj({"period": opt(s("string", enum=["quarter", "month", "90d"])),
                                  "lang": opt(s("string", enum=["en", "fr", "both"])),
                                  "as_of": opt(s("string", format="date")), "sample": opt(BOOL),
                                  "html_only": opt(BOOL)}, []),
    "CommandParameter": obj({"name": STR, "type": s("string", enum=["string", "integer", "boolean", "enum"]),
                             "required": BOOL, "description": STR, "values": opt(arr(STR))}),
    "CommandDefinition": obj({"id": STR, "description": STR, "permission": STR,
                              "parameters": arr(R("CommandParameter")), "timeout_seconds": INT,
                              "single_flight": BOOL,
                              "available": BOOL, "unavailable_reason": NSTR}),
    "CommandExecuteRequest": obj({"parameters": opt(s("object", additionalProperties=True))}, []),
    "CommandRun": obj({"id": s("string", pattern="^cmd-"), "command_id": STR,
                       "status": s("string", enum=["queued", "running", "succeeded", "failed", "timed_out"]),
                       "requested_by": STR, "started_at": NDT, "finished_at": NDT,
                       "output": NSTR, "output_truncated": BOOL, "error": NSTR}),
    # ---- integrations, settings
    "IntegrationHealth": obj({"id": HEALTH_ID, "status": s("string", enum=["ok", "warn", "fail", "disabled",
                                                                           "unknown"]),
                              "detail": STR, "checked_at": DT, "latency_ms": NINT}),
    "Settings": obj({"session_idle_minutes": INT, "session_absolute_hours": INT, "mfa_required": BOOL,
                     "password_min_length": INT, "lockout_threshold": INT, "lockout_minutes": INT,
                     "audit_retention_days": s("integer", minimum=90, maximum=3650,
                                               description="Audit rows older than this are purged by a maintenance command, never by the API.")}),
    "SettingsUpdate": obj({"session_idle_minutes": opt(INT), "session_absolute_hours": opt(INT),
                           "mfa_required": opt(BOOL), "password_min_length": opt(INT),
                           "lockout_threshold": opt(INT), "lockout_minutes": opt(INT),
                           "audit_retention_days": opt(s("integer", minimum=90, maximum=3650))}, []),
}

RESPONSES = {
    "Unauthenticated": resp("No or expired session (UNAUTHENTICATED), or MFA step pending (MFA_REQUIRED)", R("Error")),
    "Forbidden": resp("Missing permission or CSRF failure (FORBIDDEN)", R("Error")),
    "NotFound": resp("Unknown or invisible resource, or an unlisted path (NOT_FOUND)", R("Error")),
    "Validation": resp("Invalid input (VALIDATION_ERROR)", R("Error")),
    "Conflict": resp("State conflict, e.g. duplicate scan request (CONFLICT)", R("Error")),
    "PolicyViolation": resp("Scan safety rule failed (SCAN_POLICY_VIOLATION); details[0].code names the rule", R("Error")),
    "RateLimited": resp("Too many requests (RATE_LIMITED); Retry-After header set", R("Error")),
    "Upstream": resp("An integration is unavailable (UPSTREAM_UNAVAILABLE); details[0].source names it", R("Error")),
    "Disabled": resp("Capability reserved, not offered in v1 (FEATURE_DISABLED)", R("Error")),
}
for k, v in RESPONSES.items():
    v["content"]["application/json"]["schema"] = R("Error")

PARAMS = {
    "page": {"name": "page", "in": "query", "schema": {"type": "integer", "minimum": 1, "default": 1}},
    "page_size": {"name": "page_size", "in": "query",
                  "schema": {"type": "integer", "minimum": 1, "maximum": 200, "default": 25}},
}


def q(name, schema=None, desc=None):
    p = {"name": name, "in": "query", "schema": schema or STR}
    if desc:
        p["description"] = desc
    return p


def sort_param(*fields):
    return q("sort", desc="One field, optionally prefixed with '-'. Allowed: " + ", ".join(fields))


def path_param(name, desc=None):
    p = {"name": name, "in": "path", "required": True, "schema": STR}
    if desc:
        p["description"] = desc
    return p


PAGING = [{"$ref": "#/components/parameters/page"}, {"$ref": "#/components/parameters/page_size"}]

# ------------------------------------------------------------------ operations
PATHS = {}
STD = {"401": err("Unauthenticated"), "403": err("Forbidden"), "429": err("RateLimited")}


def op(method, path, tag, summary, access, perm=None, *, ok=None, status="200", params=None, body=None,
       errors=(), content_type="application/json", extra=None, id_=None, policy=False):
    """access: public | session | permission"""
    o = {"tags": [tag], "summary": summary, "operationId": id_ or f"{method}_{path}".replace("/", "_")
         .replace("{", "").replace("}", "").replace("-", "_").replace("__", "_").strip("_"),
         "x-access": access}
    if perm:
        o["x-permission"] = perm
        st = PERM_STATUS[perm]
        assert st in ("active", "reserved"), perm
        if st == "reserved":
            o["x-feature"] = "reserved"
    if params:
        o["parameters"] = params
    if body is not None:
        o["requestBody"] = {"required": True, "content": {"application/json": {"schema": body}}}
    r = {}
    if ok is None:
        r[status] = {"description": "No content"}
    else:
        r[status] = ok
    if access != "public":
        r["401"] = err("Unauthenticated")
    if access == "permission":
        r["403"] = err("Forbidden")
    if method in ("post", "put", "patch", "delete"):
        r.setdefault("403", err("Forbidden"))
    names = {"401": "Unauthenticated", "404": "NotFound", "409": "Conflict", "422": "Validation", "429": "RateLimited",
             "502": "Upstream", "501": "Disabled"}
    for e in errors:
        r[e] = err("PolicyViolation" if (e == "422" and policy) else names[e])
    if extra:
        o.update(extra)
    o["responses"] = r
    if access == "public":
        o["security"] = []
    PATHS.setdefault(path, {})[method] = o
    return o


def _named(inner, list_=False):
    """Named envelope schemas keep the file small and give the generated types readable names."""
    if "$ref" in inner:
        base = inner["$ref"].rsplit("/", 1)[1]
        name = f"{base}ListResponse" if list_ else f"{base}Response"
        SCHEMAS.setdefault(name, env_of(arr(inner), "ListMeta") if list_ else env_of(inner))
        return R(name)
    if inner.get("type") == "array" and "$ref" in inner["items"] and not list_:
        base = inner["items"]["$ref"].rsplit("/", 1)[1]
        name = f"{base}ArrayResponse"
        SCHEMAS.setdefault(name, env_of(inner))
        return R(name)
    return env_of(arr(inner), "ListMeta") if list_ else env_of(inner)


def one(schema, desc="OK"):
    return resp(desc, _named(schema))


def many(schema, desc="OK"):
    return resp(desc, _named(schema, list_=True))


# system
op("get", "/system/health", "system", "Liveness only; touches no dependency", "public",
   ok=one(obj({"status": s("string", enum=["ok"])})))
op("get", "/system/info", "system", "Non-sensitive version and feature information", "permission",
   "dashboard.read", ok=one(R("SystemInfo")))
# auth
op("post", "/auth/login", "auth", "Step 1: username and password", "public", body=R("LoginRequest"),
   ok=one(R("StateData")), errors=("401", "422", "429"),
   extra={"description": "Wrong password, unknown user and locked account all answer UNAUTHENTICATED with the "
                         "same message. Creates a pre-auth session cookie."})
op("get", "/auth/me", "auth", "Current user and login state", "session", ok=one(R("Me")),
   extra={"description": "Anonymous: 401 UNAUTHENTICATED. Pre-auth session: 200 with state other than "
                         "authenticated and empty roles and permissions."})
op("post", "/auth/logout", "auth", "End the session", "session", status="204")
op("post", "/auth/mfa/verify", "auth", "Step 2: TOTP code or single-use recovery code", "session",
   body=R("MfaVerifyRequest"), ok=one(R("StateData")), errors=("422", "429"))
op("post", "/auth/mfa/enroll/start", "auth", "Start TOTP enrollment; the secret is shown once", "session",
   ok=one(R("MfaEnrollStart")), errors=("409",),
   extra={"description": "409 CONFLICT when MFA is already enrolled for this user."})
op("post", "/auth/mfa/enroll/confirm", "auth", "Confirm enrollment; recovery codes are shown once", "session",
   body=R("MfaEnrollConfirmRequest"), ok=one(R("RecoveryCodes")), errors=("422", "429"))
op("post", "/auth/password/change", "auth", "Change own password", "session", body=R("PasswordChangeRequest"),
   ok=one(R("StateData")), errors=("422", "429"))
op("get", "/auth/sessions", "auth", "Own active sessions", "session", ok=one(arr(R("Session"))))
op("delete", "/auth/sessions/{session_id}", "auth", "Revoke one of own sessions", "session",
   params=[path_param("session_id")], status="204", errors=("404",))
op("post", "/setup/bootstrap", "auth", "Create the first administrator (closes itself afterwards)", "public",
   body=R("BootstrapRequest"), ok=one(R("StateData")), errors=("404", "422", "429"),
   extra={"description": "404 NOT_FOUND once an administrator exists."})
# users
op("get", "/users", "users", "List users", "permission", "users.read", params=PAGING + [
    q("q"), q("active", BOOL), q("role"), sort_param("username", "created_at", "last_login_at")],
   ok=many(R("User")))
op("post", "/users", "users", "Create a user (initial password, must be changed at first login)", "permission",
   "users.manage", body=R("UserCreate"), status="201", ok=one(R("User"), "Created"), errors=("409", "422"))
op("get", "/users/{id}", "users", "User details", "permission", "users.read", params=[path_param("id")],
   ok=one(R("User")), errors=("404",))
op("patch", "/users/{id}", "users", "Update display name, roles or active flag", "permission", "users.manage",
   params=[path_param("id")], body=R("UserUpdate"), ok=one(R("User")), errors=("404", "422"))
op("post", "/users/{id}/disable", "users", "Disable a user and revoke all sessions", "permission",
   "users.manage", params=[path_param("id")], ok=one(R("User")), errors=("404",))
op("post", "/users/{id}/mfa/reset", "users", "Reset MFA; the user must enroll again", "permission",
   "users.manage", params=[path_param("id")], status="204", errors=("404",))
op("get", "/users/{id}/sessions", "users", "Sessions of a user", "permission", "users.read",
   params=[path_param("id")], ok=one(arr(R("Session"))), errors=("404",))
op("delete", "/users/{id}/sessions/{sid}", "users", "Revoke a user's session", "permission", "users.manage",
   params=[path_param("id"), path_param("sid")], status="204", errors=("404",))
# roles
op("get", "/roles", "roles", "List roles", "permission", "roles.read", ok=one(arr(R("Role"))))
op("post", "/roles", "roles", "Create a role", "permission", "roles.manage", body=R("RoleWrite"),
   status="201", ok=one(R("Role"), "Created"), errors=("409", "422"))
op("patch", "/roles/{id}", "roles", "Update a role (system roles keep their name)", "permission",
   "roles.manage", params=[path_param("id")], body=R("RoleWrite"), ok=one(R("Role")), errors=("404", "422"))
op("get", "/permissions", "roles", "Permission registry", "permission", "roles.read",
   ok=one(arr(R("Permission"))))
# audit
op("get", "/audit", "audit", "Audit events (append-only; no write or delete endpoint exists)", "permission",
   "audit.read", params=PAGING + [q("actor_id"), q("action"), q("resource_type"),
                                  q("outcome", s("string", enum=["success", "failure", "denied"])),
                                  q("from", DT), q("to", DT), sort_param("occurred_at")],
   ok=many(R("AuditEvent")))
# dashboard
op("get", "/dashboard/summary", "dashboard", "Consolidated overview; sources degrade independently",
   "permission", "dashboard.read", ok=one(R("DashboardSummary")),
   extra={"description": "findings is null while its source is unavailable (see meta.sources); never zeros."})
# assets
ASSET_Q = PAGING + [q("q"), q("status", s("string", enum=["active", "paused", "invalid"])),
                    q("type", s("string", enum=["application", "server"])), q("criticality"),
                    sort_param("name", "criticality_weight", "last_scan_at", "next_scan_at")]
op("get", "/assets", "assets", "List assets", "permission", "assets.read", params=ASSET_Q, ok=many(R("Asset")),
   errors=("502",))
op("get", "/assets/{id}", "assets", "Asset details", "permission", "assets.read", params=[path_param("id")],
   ok=one(R("Asset")), errors=("404", "502"))
op("get", "/assets/{id}/scans", "assets", "Scan history of an asset", "permission", "scans.read",
   params=[path_param("id")] + PAGING, ok=many(R("Scan")), errors=("404", "502"))
op("get", "/assets/{id}/findings", "assets", "Findings of an asset", "permission", "findings.read",
   params=[path_param("id")] + PAGING, ok=many(R("Finding")), errors=("404", "502"))
op("post", "/assets", "assets", "Create an asset in DefectDojo", "permission", "assets.manage",
   body=R("AssetCreate"), status="201", ok=one(R("Asset"), "Created"), errors=("409", "422", "502"))
op("patch", "/assets/{id}", "assets", "Edit an asset (targets, cadence override)", "permission",
   "assets.manage", params=[path_param("id")], body=R("AssetUpdate"), ok=one(R("Asset")),
   errors=("404", "422", "502"))
op("post", "/assets/{id}/pause", "assets", "Pause scanning (scan:off)", "permission", "assets.manage",
   params=[path_param("id")], ok=one(R("Asset")), errors=("404", "502"))
op("post", "/assets/{id}/resume", "assets", "Resume scanning", "permission", "assets.manage",
   params=[path_param("id")], ok=one(R("Asset")), errors=("404", "502"))
op("put", "/assets/{id}/scans", "assets", "Add or remove scan tags", "permission", "assets.manage",
   params=[path_param("id")], body=R("AssetScanTags"), ok=one(R("Asset")), errors=("404", "422", "502"))
op("post", "/assets/sync", "assets", "Refresh the asset cache from DefectDojo", "permission", "assets.manage",
   ok=resp("Accepted", env_of(R("CommandRun"))), status="202", errors=("502",))
# findings
op("get", "/findings", "findings", "List findings (never summed across origins)", "permission", "findings.read",
   params=PAGING + [q("asset"), q("priority", PRIO), q("severity", SEV),
                    q("status", s("string", enum=["active", "mitigated", "false_positive", "risk_accepted",
                                                   "out_of_scope", "duplicate"])), q("origin"),
                    q("environment", ENV), q("cve"), q("kev", BOOL), q("q"),
                    sort_param("priority", "severity", "epss_score", "first_seen")],
   ok=many(R("Finding")), errors=("502",))
op("get", "/findings/{id}", "findings", "Finding details", "permission", "findings.read",
   params=[path_param("id")], ok=one(R("Finding")), errors=("404", "502"))
op("post", "/findings/{id}/triage", "findings", "Reserved: always FEATURE_DISABLED in v1", "permission",
   "findings.triage", params=[path_param("id")], ok=err("Disabled"), status="501", errors=())
# dependencies
op("get", "/dependencies/projects", "dependencies", "Dependency-Track projects", "permission",
   "dependencies.read", params=PAGING + [q("q"), q("asset")], ok=many(R("DependencyProject")), errors=("502",))
op("get", "/dependencies/projects/{uuid}", "dependencies", "Project details", "permission",
   "dependencies.read", params=[path_param("uuid")], ok=one(R("DependencyProject")), errors=("404", "502"))
op("get", "/dependencies/projects/{uuid}/components", "dependencies", "Components of a project", "permission",
   "dependencies.read", params=[path_param("uuid")] + PAGING, ok=many(R("DependencyComponent")),
   errors=("404", "502"))
op("get", "/dependencies/projects/{uuid}/vulnerabilities", "dependencies", "Vulnerabilities of a project",
   "permission", "dependencies.read", params=[path_param("uuid")] + PAGING + [q("severity", DEP_SEV)],
   ok=many(R("DependencyVulnerability")), errors=("404", "502"))
# scans
op("get", "/scans", "scans", "Scans: user requests and scheduler runs", "permission", "scans.read",
   params=PAGING + [q("asset"), q("scanner"), q("status", SCAN_STATUS),
                    q("trigger", s("string", enum=["user", "scheduler", "cli"])),
                    sort_param("requested_at", "started_at", "finished_at")], ok=many(R("Scan")))
op("post", "/scans", "scans", "Request a scan; the daemon runs it", "permission", "scans.launch",
   body=R("ScanRequest"), status="202", ok=one(R("Scan"), "Accepted: status requested"),
   errors=("404", "409", "422"), policy=True,
   extra={"description": "422 is SCAN_POLICY_VIOLATION with details[0].code naming the rule. The environment "
                         "is derived from the profile and is not accepted."})
op("get", "/scans/tools", "scans", "Scanners and profiles available (from the manifests)", "permission",
   "scans.read", ok=one(arr(R("ScanTool"))))
op("get", "/scans/{id}", "scans", "One scan (id req-N or run-N)", "permission", "scans.read",
   params=[path_param("id")], ok=one(R("Scan")), errors=("404",))
op("get", "/scans/{id}/logs", "scans", "Log text from a byte offset (redacted)", "permission", "scans.read",
   params=[path_param("id"), q("offset", s("integer", minimum=0, default=0))], ok=one(R("ScanLogChunk")),
   errors=("404",), extra={"description": "NOT_FOUND with details[0].reason log_purged after retention."})
op("post", "/scans/{id}/cancel", "scans", "Reserved: always FEATURE_DISABLED in v1", "permission",
   "scans.cancel", params=[path_param("id")], ok=err("Disabled"), status="501")
op("get", "/jobs/{id}/events", "scans", "Server-Sent Events of one scan; resume with Last-Event-ID",
   "permission", "scans.read",
   params=[path_param("id"), {"name": "Last-Event-ID", "in": "header", "schema": INT}],
   ok=resp("Event stream. Each event: id = sequence, data = JobEvent JSON.", R("JobEvent"),
           content_type="text/event-stream"), errors=("404", "429"),
   extra={"description": "At most 5 concurrent streams per user: the sixth gets 429 RATE_LIMITED with Retry-After. "
                         "Clients close the stream after scan.completed or scan.failed. scan.log_appended is "
                         "defined but NOT emitted in v1: clients poll /scans/{id}/logs."})
# schedules
op("get", "/schedules", "schedules", "Derived schedule (not a stored table)", "permission", "schedules.read",
   params=PAGING + [q("asset"), q("tool"), q("decision", s("string", enum=["run", "wait", "skip"]))],
   ok=many(R("ScheduleEntry")), errors=("502",))
op("get", "/schedules/due", "schedules", "Entries the scheduler would run now", "permission", "schedules.read",
   params=PAGING, ok=many(R("ScheduleEntry")), errors=("502",))
op("patch", "/schedules/{asset_id}/{tool}", "schedules", "Set or clear the cadence override (an asset edit)",
   "permission", "schedules.manage", params=[path_param("asset_id"), path_param("tool")],
   body=R("ScheduleUpdate"), ok=one(R("Asset")), errors=("404", "422", "502"))
# monitoring
op("get", "/monitoring/summary", "monitoring", "Wazuh summary", "permission", "monitoring.read",
   ok=one(R("MonitoringSummary")), errors=("502",))
op("get", "/monitoring/agents", "monitoring", "Wazuh agents", "permission", "monitoring.read",
   params=PAGING, ok=many(R("MonitoringAgent")), errors=("502",))
op("get", "/monitoring/vulnerabilities", "monitoring", "Wazuh vulnerabilities (not the Dojo copies)",
   "permission", "monitoring.read", params=PAGING + [q("severity", SEV), q("agent")],
   ok=many(R("MonitoringVulnerability")), errors=("502",),
   extra={"description": "Alerts, FIM and SCA views are added in contract 1.3."})
# reports
op("get", "/reports", "reports", "Generated reports (files in data/reports)", "permission", "reports.read",
   params=PAGING, ok=many(R("ReportFile")))
op("get", "/reports/{id}", "reports", "Report metadata", "permission", "reports.read", params=[path_param("id")],
   ok=one(R("ReportFile")), errors=("404",))
op("get", "/reports/{id}/download", "reports", "Download by id, never by path", "permission", "reports.download",
   params=[path_param("id")], ok={"description": "File", "content": {
       "application/pdf": {"schema": {"type": "string", "format": "binary"}},
       "text/html": {"schema": {"type": "string", "format": "binary"}}}}, errors=("404",))
op("post", "/reports", "reports", "Generate a report (runs as a command; no --send, no --out)", "permission",
   "reports.generate", body=R("ReportGenerateRequest"), status="202",
   ok=one(R("CommandRun"), "Accepted"), errors=("409", "422"))
# commands
op("get", "/commands", "commands", "Allowlisted commands", "permission", "commands.read",
   ok=one(arr(R("CommandDefinition"))))
op("get", "/commands/{id}", "commands", "One command definition", "permission", "commands.read",
   params=[path_param("id")], ok=one(R("CommandDefinition")), errors=("404",))
op("post", "/commands/{id}/execute", "commands", "Run an allowlisted command", "permission", "commands.read",
   params=[path_param("id")], body=R("CommandExecuteRequest"), status="202",
   ok=one(R("CommandRun"), "Accepted"), errors=("404", "409", "422", "501"),
   extra={"x-extra-permission": "the command's own permission from the registry (CONTRACTS-001 section 9)",
          "description": "Route access needs commands.read; the registry entry's permission is checked in "
                         "addition, and the stricter one decides."})
op("get", "/commands/runs/{run_id}", "commands", "Status and redacted output of a command run", "permission",
   "commands.read", params=[path_param("run_id")], ok=one(R("CommandRun")), errors=("404",))
# integrations
op("get", "/integrations", "integrations", "Health of every integration", "permission", "integrations.read",
   ok=one(arr(R("IntegrationHealth"))))
op("post", "/integrations/{id}/check", "integrations", "Run a health check now", "permission",
   "integrations.read", params=[path_param("id")], ok=one(R("IntegrationHealth")), errors=("404",))
# settings
op("get", "/settings", "settings", "Non-secret security settings", "permission", "settings.read",
   ok=one(R("Settings")))
op("patch", "/settings", "settings", "Change non-secret security settings", "permission", "settings.manage",
   body=R("SettingsUpdate"), ok=one(R("Settings")), errors=("422",))

# ------------------------------------------------------------------ assemble
TAGS = sorted({o["tags"][0] for p in PATHS.values() for o in p.values()})
spec = {
    "openapi": "3.0.3",
    "info": {"title": "ASPM API", "version": CONTRACT_VERSION,
             "description": "Contract for the ASPM web console API. Source of truth with CONTRACTS-001 and "
                            "contracts/CHANGELOG.md. Every operation carries x-access and x-permission. "
                            "Unlisted paths do not exist. This file is served by no endpoint."},
    "servers": [{"url": "/api/v1"}],
    "tags": [{"name": t} for t in TAGS],
    "security": [{"cookieAuth": []}],
    "paths": dict(sorted(PATHS.items())),
    "components": {
        "securitySchemes": {
            "cookieAuth": {"type": "apiKey", "in": "cookie", "name": "aspm_session",
                           "description": "HttpOnly server-side session. State-changing requests also need the "
                                          "X-CSRF-Token header (double submit of the aspm_csrf cookie)."}},
        "parameters": PARAMS,
        "responses": RESPONSES,
        "schemas": dict(sorted(SCHEMAS.items(), key=lambda kv: (kv[0].endswith("Response"), kv[0]))),
    },
}
# strip helper keys
def clean(x):
    if isinstance(x, dict):
        x.pop("x-optional", None)
        for v in x.values():
            clean(v)
    elif isinstance(x, list):
        for v in x:
            clean(v)
clean(spec)
class NoAlias(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


(OUT / "openapi.yaml").write_text(yaml.dump(spec, Dumper=NoAlias, sort_keys=False, width=110, allow_unicode=True))

events = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": "aspm-job-event",
          "title": "ASPM job event (SSE data)", "version": CONTRACT_VERSION, **json.loads(json.dumps(job_event_schema()))}
# JSON Schema draft 2020-12 does not use 'nullable': convert
def to_json_schema(x):
    if isinstance(x, dict):
        x = {k: to_json_schema(v) for k, v in x.items()}
        if x.pop("nullable", False):
            t = x.get("type")
            if "enum" in x:
                x["enum"] = list(x["enum"]) + [None]
            x["type"] = [t, "null"] if isinstance(t, str) else t
        return x
    if isinstance(x, list):
        return [to_json_schema(v) for v in x]
    return x
(OUT / "events.schema.json").write_text(json.dumps(to_json_schema(events), indent=2) + "\n")
print("operations:", sum(len(p) for p in PATHS.values()), "paths:", len(PATHS), "schemas:", len(SCHEMAS))
