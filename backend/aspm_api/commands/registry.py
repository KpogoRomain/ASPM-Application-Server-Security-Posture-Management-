"""The allowlist: CONTRACTS-001 section 9, entry by entry.

Pure (standard library only). A command is an ID, a permission, typed parameters, a timeout, an optional
single-flight group and a function that turns VALIDATED parameters into CLI arguments. Parameter values are never
interpolated into a string: they become separate argv items (and only after validation).

Excluded permanently (section 9): `run --force`, any `--ask-token`, setup.sh, host verbs of aspmctl, daemon, real
cleanup, bootstrap, catalog and pin. Scans (`run`, `sbom refresh`) go only through POST /scans. Nothing here can
produce those: argv builders are fixed per entry.

--send and --out of `report generate` are not exposed in v1 (CONTRACTS-001 8.5).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Callable, Optional

from ..errors import ApiError

OUTPUT_LIMIT_BYTES = 64 * 1024                       # section 9: output limit 64 KB, redacted
SEVERITIES = ("critical", "high", "medium", "low", "info")
PERIODS = ("quarter", "month", "90d")
LANGS = ("en", "fr", "both")

_CVE = re.compile(r"^CVE-\d{4}-\d{4,19}$")
_CVSS = re.compile(r"^\d{1,2}(\.\d{1,3})?$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


@dataclass(frozen=True)
class ParamSpec:
    name: str
    type: str                                       # string | integer | boolean | enum  (openapi CommandParameter)
    description: str
    required: bool = False
    values: Optional[tuple[str, ...]] = None        # enum
    minimum: Optional[int] = None                   # integer
    maximum: Optional[int] = None


@dataclass(frozen=True)
class CommandSpec:
    id: str
    description: str
    permission: str
    params: tuple[ParamSpec, ...]
    argv: Callable[[dict[str, Any]], list[str]]     # VALIDATED params -> CLI arguments after `python -m aspm --config X`
    timeout_seconds: int
    single_flight: bool = False
    group: Optional[str] = None                     # commands that share one lock (enrich.refresh and enrich.run)
    needs_docker: bool = False                      # FEATURE_DISABLED when the API process has no Docker
    needs_dojo_write: bool = False                  # may write to DefectDojo: that child gets the WRITE token, nobody else does
    write_unless: Optional[dict[str, Any]] = None   # parameters that make a run read-only (enrich.run with dry_run true)

    def to_definition(self, unavailable_reason: Optional[str] = None) -> dict[str, Any]:
        """openapi CommandDefinition (contract 1.2.6: `available` and `unavailable_reason`)."""
        return {"id": self.id, "description": self.description, "permission": self.permission,
                "parameters": [_param_definition(p) for p in self.params],
                "timeout_seconds": self.timeout_seconds, "single_flight": self.single_flight,
                "available": unavailable_reason is None, "unavailable_reason": unavailable_reason}


def uses_write_token(spec: "CommandSpec", params: dict[str, Any]) -> bool:
    """Does THIS execution write to DefectDojo (and so need the write token)? Decided per execution from the
    parameters (contract 1.2.6): enrich.run --dry-run does not write and uses the read token."""
    if not spec.needs_dojo_write:
        return False
    return not (spec.write_unless and all(params.get(k) == v for k, v in spec.write_unless.items()))


def runs_without_write_token(spec: "CommandSpec") -> bool:
    """Can the entry run at all without the write token (as a read-only run)? Decides the listing's `available`."""
    return not spec.needs_dojo_write or spec.write_unless is not None


def _param_definition(p: ParamSpec) -> dict[str, Any]:
    d: dict[str, Any] = {"name": p.name, "type": p.type, "required": p.required, "description": p.description}
    if p.values is not None:
        d["values"] = list(p.values)
    return d


# ---------------------------------------------------------------- validation
def validate_params(spec: CommandSpec, raw: Optional[dict[str, Any]], today: Optional[date] = None) -> dict[str, Any]:
    """Typed validation. Unknown names, wrong types and out-of-range values are VALIDATION_ERROR with
    details [{field, reason}]; the offending value is never echoed. Returns the cleaned parameters (only those given)."""
    raw = raw or {}
    if not isinstance(raw, dict):
        raise ApiError("VALIDATION_ERROR", "parameters must be an object", details=[{"field": "parameters", "reason": "expected an object"}])
    known = {p.name: p for p in spec.params}
    problems: list[dict[str, str]] = []
    out: dict[str, Any] = {}
    for name in raw:
        if name not in known:
            problems.append({"field": f"parameters.{name}", "reason": "unknown parameter"})
    for p in spec.params:
        if p.name not in raw:           # an explicit null is NOT 'absent': it is a wrong value and is refused below
            if p.required:
                problems.append({"field": f"parameters.{p.name}", "reason": "required"})
            continue
        value, reason = _check(p, raw[p.name], today)
        if reason:
            problems.append({"field": f"parameters.{p.name}", "reason": reason})
        else:
            out[p.name] = value
    if problems:
        raise ApiError("VALIDATION_ERROR", "The command parameters are not valid", details=problems)
    return out


def _check(p: ParamSpec, v: Any, today: Optional[date]) -> tuple[Any, Optional[str]]:
    if p.type == "boolean":
        return (v, None) if isinstance(v, bool) else (None, "must be true or false")
    if p.type == "integer":
        if isinstance(v, bool) or not isinstance(v, int):
            return None, "must be an integer"
        if p.minimum is not None and v < p.minimum or p.maximum is not None and v > p.maximum:
            return None, f"must be between {p.minimum} and {p.maximum}"
        return v, None
    if p.type == "enum":
        return (v, None) if isinstance(v, str) and v in (p.values or ()) else (None, f"must be one of: {', '.join(p.values or ())}")
    if not isinstance(v, str):                                    # string
        return None, "must be text"
    return _check_string(p, v.strip(), today)


def _check_string(p: ParamSpec, v: str, today: Optional[date]) -> tuple[Any, Optional[str]]:
    if p.name == "cve":
        v = v.upper()
        return (v, None) if _CVE.match(v) else (None, "expected a CVE id such as CVE-2026-12345")
    if p.name == "cvss":
        if not _CVSS.match(v) or float(v) > 10.0:
            return None, "expected a number from 0 to 10"
        return v, None
    if p.name == "as_of":
        if not _DATE.match(v):
            return None, "expected a date as YYYY-MM-DD"
        try:
            day = date.fromisoformat(v)
        except ValueError:
            return None, "expected a real calendar date"
        if today is not None and day > today:
            return None, "must not be in the future"
        return v, None
    return None, "unsupported string parameter"                    # no free text: every string has a dedicated rule


# ---------------------------------------------------------------- argument builders
def _none(_p): return []


def _only_due(p): return ["--only-due"] if p.get("only_due") else []


def _explain(p):
    args = ["--severity", p["severity"]]
    if "weight" in p:
        args += ["--weight", str(p["weight"])]
    if "cve" in p:
        args += ["--cve", p["cve"]]
    if "cvss" in p:
        args += ["--cvss", p["cvss"]]
    return args


def _enrich_run(p):
    args = []
    if p.get("dry_run"):
        args.append("--dry-run")
    if "refresh" in p:
        args.append("--refresh" if p["refresh"] else "--no-refresh")
    return args


def _report(p):
    args = []
    for key, flag in (("period", "--period"), ("lang", "--lang"), ("as_of", "--as-of")):
        if key in p:
            args += [flag, p[key]]
    if p.get("sample"):
        args.append("--sample")
    if p.get("html_only"):
        args.append("--html-only")
    return args                                                    # never --send, never --out


_B = "boolean"

REGISTRY_LIST: tuple[CommandSpec, ...] = (
    CommandSpec("doctor.run", "Check configuration, manifests, state database, DefectDojo, disk and secrets. "
                "The Docker line is informational: this process has no Docker access.", "integrations.read", (),
                lambda p: ["doctor"], 120),
    CommandSpec("assets.validate", "Validate the asset cache and each asset's scan block.", "assets.read", (),
                lambda p: ["assets", "validate"], 60),
    CommandSpec("assets.sync", "Refresh the asset cache (data/assets.json) from DefectDojo. Reads DefectDojo only. "
                "Same as POST /assets/sync.", "assets.manage", (), lambda p: ["assets", "sync"], 300,
                single_flight=True, group="assets.sync"),
    CommandSpec("tools.validate", "Validate the scanner manifests.", "integrations.read", (),
                lambda p: ["tools", "validate"], 60),
    CommandSpec("schedule.due", "For every job: would the scheduler start it now, and if not, why not?", "schedules.read",
                (ParamSpec("only_due", _B, "Only list jobs that would run now (default false)."),),
                lambda p: ["schedule", "due", *_only_due(p)], 60),
    CommandSpec("enrich.status", "Age and size of the cached EPSS and KEV feeds.", "commands.read", (),
                lambda p: ["enrich", "status"], 30),
    CommandSpec("enrich.explain", "Show how a priority score is computed.", "commands.read",
                (ParamSpec("severity", "enum", "Tool severity.", True, values=SEVERITIES),
                 ParamSpec("weight", "integer", "Asset criticality weight, 1 to 5 (default 3).", minimum=1, maximum=5),
                 ParamSpec("cve", "string", "Optional CVE id, uses the cached feeds."),
                 ParamSpec("cvss", "string", "Optional CVSS base score, 0 to 10.")),
                lambda p: ["enrich", "explain", *_explain(p)], 30),
    CommandSpec("enrich.refresh", "Download the EPSS and CISA KEV feeds into the local cache.", "commands.execute", (),
                lambda p: ["enrich", "refresh"], 300, single_flight=True, group="enrich"),
    CommandSpec("enrich.run", "Score every open finding and write EPSS, KEV and priority back to DefectDojo. "
                "A real run needs the DefectDojo write credential; a dry run does not.",
                "commands.execute",
                (ParamSpec("dry_run", _B, "Compute and show, change nothing (default false)."),
                 ParamSpec("refresh", _B, "Refresh the feeds first (default true).")),
                lambda p: ["enrich", "run", *_enrich_run(p)], 1800, single_flight=True, group="enrich",
                needs_dojo_write=True, write_unless={"dry_run": True}),
    CommandSpec("notify.test", "Send a test notification.", "commands.execute", (),
                lambda p: ["notify", "test"], 60),
    CommandSpec("config.show", "Show the effective configuration, sensitive values hidden.", "settings.read", (),
                lambda p: ["config", "show"], 30),
    CommandSpec("report.generate", "Generate the executive report (one file per language) into data/reports. "
                "Same as POST /reports. Never emails and never writes outside data/reports.", "reports.generate",
                (ParamSpec("period", "enum", "quarter, month or 90d (default: the configured cadence).", values=PERIODS),
                 ParamSpec("lang", "enum", "en, fr or both (default both).", values=LANGS),
                 ParamSpec("as_of", "string", "Report date YYYY-MM-DD, not in the future (default today)."),
                 ParamSpec("sample", _B, "Use built-in sample data to preview the layout (default false)."),
                 ParamSpec("html_only", _B, "Write HTML instead of PDF (default false).")),
                lambda p: ["report", "generate", *_report(p)], 600, single_flight=True, group="report"),
    CommandSpec("cleanup.dry_run", "Show which raw outputs older than the retention period would be removed. "
                "Needs Docker.", "commands.execute", (),
                lambda p: ["cleanup", "--dry-run"], 120, needs_docker=True),
)

REGISTRY: dict[str, CommandSpec] = {c.id: c for c in REGISTRY_LIST}
assert len(REGISTRY) == len(REGISTRY_LIST) == 13, "the 12 commands of CONTRACTS-001 section 9 plus assets.sync (POST /assets/sync)"


def group_members(spec: CommandSpec) -> list[str]:
    """Command ids that share the single-flight lock with `spec`."""
    if not spec.single_flight:
        return []
    return [c.id for c in REGISTRY_LIST if c.single_flight and c.group == spec.group]
