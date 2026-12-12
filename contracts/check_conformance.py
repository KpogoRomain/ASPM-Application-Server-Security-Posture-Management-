#!/usr/bin/env python3
"""Contract conformance checks (WP0).

  python contracts/check_conformance.py                 # the contract files against each other
  python contracts/check_conformance.py --app           # + routes of the backend (needs ASPM_CONFIG)
  python contracts/check_conformance.py --app --strict  # + every documented route must exist

Exit code 0 = all checks passed, 1 = at least one failure.
Needs: pyyaml, jsonschema, openapi-spec-validator (and fastapi + the aspm packages for --app).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
METHODS = ("get", "post", "put", "patch", "delete")
failures: list[str] = []


def fail(msg: str) -> None:
    failures.append(msg)
    print(f"  FAIL  {msg}")


def ok(msg: str) -> None:
    print(f"  ok    {msg}")


def to_json_schema(x):
    """Same OpenAPI 3.0 -> JSON Schema conversion the generator used (nullable handling)."""
    if isinstance(x, dict):
        x = {k: to_json_schema(v) for k, v in x.items()}
        if x.pop("nullable", False):
            if "enum" in x:
                x["enum"] = list(x["enum"]) + [None]
            t = x.get("type")
            x["type"] = [t, "null"] if isinstance(t, str) else t
        return x
    if isinstance(x, list):
        return [to_json_schema(v) for v in x]
    return x


def load(contracts: Path):
    spec = yaml.safe_load((contracts / "openapi.yaml").read_text())
    perms = json.loads((contracts / "permissions.json").read_text())
    errors = json.loads((contracts / "errors.json").read_text())
    events = json.loads((contracts / "events.schema.json").read_text())
    log = (contracts / "CHANGELOG.md").read_text()
    return spec, perms, errors, events, log


def check_files(contracts: Path) -> dict:
    from jsonschema import Draft202012Validator
    from openapi_spec_validator import validate
    spec, perms, errors, events, log = load(contracts)
    print("contract files")
    try:
        validate(spec)
        ok("openapi.yaml is a valid OpenAPI document")
    except Exception as e:                                         # noqa: BLE001
        fail(f"openapi.yaml invalid: {e}")
    try:
        Draft202012Validator.check_schema(events)
        ok("events.schema.json is a valid JSON Schema")
    except Exception as e:                                         # noqa: BLE001
        fail(f"events.schema.json invalid: {e}")

    # one version label everywhere
    top = re.search(r"^## (\d+\.\d+\.\d+)", log, re.M)
    labels = {"CHANGELOG": top.group(1) if top else None, "openapi": spec["info"]["version"],
              "permissions": perms.get("version"), "errors": errors.get("version"),
              "events": events.get("version")}
    if len(set(labels.values())) == 1:
        ok(f"all files carry contract version {labels['openapi']}")
    else:
        fail(f"version labels differ: {labels}")

    # permissions
    pstatus = {p["id"]: p["status"] for p in perms["permissions"]}
    seen_perm = set()
    for path, item in spec["paths"].items():
        for m in METHODS:
            o = item.get(m)
            if not o:
                continue
            where = f"{m.upper()} {path}"
            acc = o.get("x-access")
            if acc not in ("public", "session", "permission"):
                fail(f"{where}: x-access missing or invalid")
            if acc == "permission":
                pid = o.get("x-permission")
                if pid not in pstatus:
                    fail(f"{where}: unknown permission {pid!r}")
                else:
                    seen_perm.add(pid)
                    if pstatus[pid] == "reserved" and o.get("x-feature") != "reserved":
                        fail(f"{where}: reserved permission {pid} without x-feature: reserved")
                    if pstatus[pid] == "reserved" and "501" not in o["responses"]:
                        fail(f"{where}: reserved route must document 501 FEATURE_DISABLED")
            elif "x-permission" in o:
                fail(f"{where}: x-permission set on a {acc} route")
            if acc != "public" and "401" not in o["responses"]:
                fail(f"{where}: protected route without a 401 response")
    ok(f"{sum(1 for p in spec['paths'].values() for m in METHODS if m in p)} operations checked for x-access / x-permission")

    # permissions that no route uses are a smell, not an error
    unused = sorted(set(pstatus) - seen_perm)
    if unused:
        print(f"  note  permissions not used by any route: {', '.join(unused)}")

    # default roles only name registered permissions
    for role, items in perms["default_roles"].items():
        for it in items:
            if it.startswith("@") or it.startswith("*"):
                continue
            if it not in pstatus:
                fail(f"default role {role}: unknown permission {it}")
    ok("default roles reference registered permissions")

    # error codes
    api_codes = [e["code"] for e in errors["api_errors"]]
    enum = spec["components"]["schemas"]["Error"]["properties"]["error"]["properties"]["code"]["enum"]
    if enum == api_codes:
        ok("Error.code enum equals errors.json api_errors")
    else:
        fail("Error.code enum differs from errors.json")
    scan_enum = spec["components"]["schemas"]["Scan"]["properties"]["error"]["properties"]["code"]["enum"]
    if scan_enum == errors["scan_error_codes"]:
        ok("Scan.error.code enum equals errors.json scan_error_codes")
    else:
        fail("Scan.error.code enum differs from errors.json")

    # the SSE event schema in OpenAPI and the standalone file are the same thing
    a = to_json_schema(spec["components"]["schemas"]["JobEvent"])
    b = {k: v for k, v in events.items() if k not in ("$schema", "$id", "title", "version")}
    if a == b:
        ok("JobEvent in openapi.yaml equals events.schema.json")
    else:
        fail("JobEvent in openapi.yaml differs from events.schema.json")
    return spec


def norm(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "{}", path)


def check_app(spec: dict, strict: bool) -> None:
    print("backend routes")
    try:
        from aspm_api.app import create_app
        app = create_app()
    except Exception as e:                                         # noqa: BLE001
        fail(f"cannot create the backend app (set ASPM_CONFIG): {e}")
        return
    documented = {(p, m) for p, item in spec["paths"].items() for m in METHODS if m in item}   # exact names
    implemented = set()
    try:                                  # works with lazily included routers (current FastAPI)
        paths = app.openapi()["paths"]
    except Exception as e:                                         # noqa: BLE001
        fail(f"cannot read the backend's routes: {e}")
        return
    for path, item in paths.items():
        if not path.startswith("/api/v1"):
            continue
        for m in item:
            if m.lower() in METHODS:
                implemented.add((path[len("/api/v1"):], m.lower()))
    extra = sorted(implemented - documented)
    missing = sorted(documented - implemented)
    for p, m in extra:
        fail(f"implemented but not in the contract: {m.upper()} {p}")
    if not extra:
        ok(f"all {len(implemented)} implemented routes are documented")
    print(f"  note  {len(missing)} documented routes not implemented yet")
    if strict:
        for p, m in missing:
            fail(f"documented but not implemented: {m.upper()} {p}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--contracts", type=Path, default=HERE)
    ap.add_argument("--app", action="store_true", help="also check the backend's routes")
    ap.add_argument("--strict", action="store_true", help="with --app: every documented route must exist")
    a = ap.parse_args()
    spec = check_files(a.contracts)
    if a.app:
        check_app(spec, a.strict)
    print()
    print("RESULT:", "FAILED" if failures else "all checks passed", f"({len(failures)} failures)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
