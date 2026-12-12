"""HTTP pull runners (manifest `runner: http_pull`).

Currently: Wazuh indexer vulnerability states (Wazuh 4.8+, index wazuh-states-vulnerabilities-*)
-> DefectDojo "Generic Findings Import" JSON. Read-only: only _search / scroll calls.
Credentials: WAZUH_INDEXER_URL, WAZUH_USER, WAZUH_PASS (environment or secrets/credentials.yml).
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Optional

import requests

from .config import Secrets
from .models import Asset, Manifest, Settings


class PullError(Exception):
    pass


SEVERITY = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
DEFAULT_INDEX = "wazuh-states-vulnerabilities-*"
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}")


# ----------------------------------------------------------------- normalizing
def get_path(doc: dict, dotted: str, default: Any = None) -> Any:
    """Read 'a.b.c' from a nested document; flat dotted keys are accepted as well."""
    if dotted in doc:
        return doc[dotted]
    node: Any = doc
    for part in dotted.split("."):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return default
    return node


def to_finding(doc: dict) -> dict:
    """One Wazuh vulnerability-state document -> one Dojo generic finding (tolerant of missing fields)."""
    vid = str(get_path(doc, "vulnerability.id") or "unknown").strip()
    pkg = str(get_path(doc, "package.name") or "unknown-package")
    ver = str(get_path(doc, "package.version") or "")
    ptype = get_path(doc, "package.type")
    path = get_path(doc, "package.path")
    agent_name = str(get_path(doc, "agent.name") or "unknown-agent")
    agent_id = str(get_path(doc, "agent.id") or "")
    sev_raw = str(get_path(doc, "vulnerability.severity") or "").strip().lower()
    severity = SEVERITY.get(sev_raw, "Info")

    desc = [str(get_path(doc, "vulnerability.description") or "").strip() or f"{vid} affects {pkg} {ver}".strip()]
    desc.append(f"Agent: {agent_name}" + (f" (id {agent_id})" if agent_id else ""))
    desc.append(f"Package: {pkg} {ver}".strip() + (f" [{ptype}]" if ptype else ""))
    if path:
        desc.append(f"Path: {path}")
    os_name = get_path(doc, "host.os.full") or get_path(doc, "host.os.name")
    if os_name:
        desc.append(f"Operating system: {os_name}")

    refs = get_path(doc, "vulnerability.reference")
    if isinstance(refs, list):
        refs = "\n".join(str(r) for r in refs)

    tags = ["wazuh", f"agent:{agent_name}"]
    if sev_raw and severity == "Info":
        tags.append(f"wazuh-severity:{sev_raw}")          # e.g. 'untriaged': not scored yet

    finding: dict = {
        "title": f"{vid} in {pkg} {ver}".strip(),
        "severity": severity,
        "description": "\n".join(desc),
        "mitigation": f"Update {pkg} to a version that fixes {vid}.",
        "active": True, "verified": False,
        "component_name": pkg, "component_version": ver,
        "vulnerability_ids": [vid],
        "unique_id_from_tool": ":".join([agent_id or agent_name, vid, pkg, ver] + ([str(path)] if path else [])),
        "tags": tags,
    }
    if refs:
        finding["references"] = str(refs)
    score, score_version = get_path(doc, "vulnerability.score.base"), str(get_path(doc, "vulnerability.score.version") or "")
    if isinstance(score, (int, float)) and not isinstance(score, bool) and not score_version.startswith("2"):
        finding["cvssv3_score"] = float(score)
    detected = str(get_path(doc, "vulnerability.detected_at") or "")
    if _DATE.match(detected):
        finding["date"] = detected[:10]
    return finding


# -------------------------------------------------------------------- fetching
def tls_setting(settings: Settings):
    """requests' `verify`: a CA file, True, or False (self-signed certificate, set explicitly)."""
    cfg = settings.wazuh or {}
    if cfg.get("ca_cert"):
        return str(cfg["ca_cert"])
    if cfg.get("verify_tls") is False:
        requests.packages.urllib3.disable_warnings()
        return False
    return True


def _check(r, what: str, index: str) -> None:
    if r.status_code == 401:
        raise PullError("the Wazuh indexer rejected the credentials (401): check WAZUH_USER / WAZUH_PASS")
    if r.status_code == 403:
        raise PullError(f"no permission to {what} (403): the user's role needs read access on {index}")
    if r.status_code >= 400:
        raise PullError(f"{what} failed: HTTP {r.status_code} {str(r.text)[:300]}")


def fetch_documents(url: str, user: str, password: str, index: str, agents: list[str],
                    verify=True, session=None, page: int = 1000, timeout: int = 120,
                    max_docs: int = 250_000) -> list[dict]:
    """All vulnerability documents of the given agents (scroll API, read-only)."""
    s = session or requests.Session()
    s.auth, s.verify = (user, password), verify
    base = url.rstrip("/")
    scroll_id = None
    try:
        for field in ("agent.name", "agent.name.keyword"):       # 4.8+ maps agent.name as keyword
            body = {"size": page, "sort": ["_doc"], "query": {"terms": {field: agents}}}
            r = s.post(f"{base}/{index}/_search", params={"scroll": "2m"}, json=body, timeout=timeout)
            if r.status_code == 400 and field == "agent.name":
                continue
            break
        _check(r, f"search {index}", index)
        data = r.json()
        scroll_id = data.get("_scroll_id")
        docs: list[dict] = []
        while True:
            hits = (data.get("hits") or {}).get("hits") or []
            if not hits:
                break
            docs += [h["_source"] for h in hits]
            if len(docs) > max_docs:
                raise PullError(f"more than {max_docs} documents for {agents}: refusing (check the agent filter)")
            if not scroll_id:
                break
            r = s.post(f"{base}/_search/scroll", json={"scroll": "2m", "scroll_id": scroll_id}, timeout=timeout)
            _check(r, "continue the scroll", index)
            data = r.json()
            scroll_id = data.get("_scroll_id", scroll_id)
        return docs
    except requests.RequestException as e:
        raise PullError(f"cannot reach the Wazuh indexer at {base}: {type(e).__name__}: {str(e)[:200]}") from e
    finally:
        if scroll_id:
            try:
                s.delete(f"{base}/_search/scroll", json={"scroll_id": [scroll_id]}, timeout=30)
            except Exception:
                pass


def wazuh_ping(url: str, user: str, password: str, index: str = DEFAULT_INDEX, verify=True, session=None) -> int:
    """Number of vulnerability documents the user can see (never calls GET /, which least-privilege users may not)."""
    s = session or requests.Session()
    s.auth, s.verify = (user, password), verify
    try:
        r = s.post(f"{url.rstrip('/')}/{index}/_search", json={"size": 0, "track_total_hits": True}, timeout=30)
    except requests.RequestException as e:
        raise PullError(f"cannot reach the Wazuh indexer: {type(e).__name__}: {str(e)[:160]}") from e
    _check(r, f"search {index}", index)
    return int(((r.json().get("hits") or {}).get("total") or {}).get("value", 0))


# ------------------------------------------------------------------ the runner
def run_pull(manifest: Manifest, asset: Asset, secrets: Secrets, settings: Settings,
             out_dir: Path, log, session=None) -> list[str]:
    """Executes the pull for one asset, writes the manifest outputs, returns notes for the run."""
    src = (manifest.model_extra or {}).get("source") or {}
    if src.get("type") != "wazuh_indexer":
        raise PullError(f"unsupported pull source type {src.get('type')!r}")
    agents = list(asset.targets.get("wazuh_agents") or [])
    if not agents:
        raise PullError("the asset has no wazuh_agent in its ---aspm--- block")
    creds = {n: secrets.get(n) for n in ("WAZUH_INDEXER_URL", "WAZUH_USER", "WAZUH_PASS")}
    missing = [n for n, v in creds.items() if not v]
    if missing:
        raise PullError(f"{', '.join(missing)} not set (environment or secrets/credentials.yml; "
                        f"for the service put them in secrets/aspm.env)")
    index = src.get("index") or DEFAULT_INDEX
    docs = fetch_documents(creds["WAZUH_INDEXER_URL"], creds["WAZUH_USER"], creds["WAZUH_PASS"],
                           index, agents, verify=tls_setting(settings), session=session)
    log.write(f"# pull: {len(docs)} document(s) for agent(s) {agents} from {index}\n".encode())
    if not docs:
        raise PullError(
            f"no vulnerability documents for agent(s) {agents} in {index}. Possible causes: the agent name "
            f"is wrong (it must equal the Wazuh agent name), the agent is not reporting, or Vulnerability "
            f"Detection is off. Nothing was imported, so existing findings are NOT closed by mistake.")
    per_agent: dict[str, int] = {a: 0 for a in agents}
    for d in docs:
        n = str(get_path(d, "agent.name") or "")
        per_agent[n] = per_agent.get(n, 0) + 1
    findings = [to_finding(d) for d in docs]
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "wazuh.json").write_text(json.dumps({"findings": findings}))
    (out_dir / "wazuh-sample.json").write_text(json.dumps(docs[:3], indent=2))    # for debugging field names
    notes = [f"pulled {len(docs)} vulnerability document(s): " + ", ".join(f"{a}={n}" for a, n in per_agent.items())]
    silent = [a for a in agents if per_agent.get(a, 0) == 0]
    if silent:
        notes.append(f"WARNING: no documents for agent(s) {silent} (wrong name, or not reporting)")
    return notes
