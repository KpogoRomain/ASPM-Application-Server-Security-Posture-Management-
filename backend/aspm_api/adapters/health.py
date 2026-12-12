"""Integration health (contract 5.7). Implements `HealthService`.

The orchestrator's `doctor` is one terminal command (it prints and exits), so its logic cannot be imported. This
module repeats its checks on top of the reusable parts: DojoClient.ping, DTrackClient.ping, pull.wazuh_ping,
feeds.feed_ages, manifests.load_manifests, Notifier.configured. Differences from `doctor`, on purpose:
  * the state database is opened READ-ONLY (state.connect() runs migrations, which write);
  * details are generic: no URL, host, response body or credential ever appears in a result;
  * an integration that is switched off is `disabled`, not WARN; `docker` is always `unknown` (the API process does
    not talk to Docker); SMTP not configured is `disabled`.
A check never raises: a broken integration is a `fail` or `warn` result.
"""
from __future__ import annotations

import logging
import shutil
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .interfaces import IntegrationHealth, IntegrationId, NotFound, UpstreamUnavailable

log = logging.getLogger("aspm_api.adapters.health")

ORDER: tuple[IntegrationId, ...] = ("defectdojo", "dependency_track", "wazuh", "docker", "gvm", "smtp", "feeds",
                                    "state_db")
_REASON_TEXT = {"timeout": "timed out", "unreachable": "unreachable", "unauthorized": "credentials rejected (401)",
                "forbidden": "permission denied (403)", "malformed": "unexpected response",
                "not_configured": "credential not configured", "error": "request failed"}


def classify_text(message: str) -> str:
    """Orchestrator errors are free text written for a terminal; reduce them to a generic reason."""
    m = (message or "").lower()
    if "401" in m or "rejected" in m:
        return "unauthorized"
    if "403" in m or "permission" in m:
        return "forbidden"
    if "cannot reach" in m or "connection" in m or "timed out" in m:
        return "unreachable"
    return "error"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class OrchestratorHealthService:
    def __init__(self, settings: Any, secrets: Any, *, dojo: Any, clock: Callable[[], datetime] = _utcnow,
                 dt_client_factory: Optional[Callable[[str, str, bool], Any]] = None,
                 wazuh_ping: Optional[Callable[..., int]] = None,
                 wazuh_api_ping: Optional[Callable[..., int]] = None, timeout: int = 15):
        self._s, self._sec, self._dojo, self._clock, self._timeout = settings, secrets, dojo, clock, timeout
        self._dt_factory = dt_client_factory
        self._wazuh_ping = wazuh_ping
        self._wazuh_api_ping = wazuh_api_ping

    # ------------------------------------------------------------------ public
    def check_all(self) -> list[IntegrationHealth]:
        with ThreadPoolExecutor(max_workers=len(ORDER)) as pool:
            return list(pool.map(self.check, ORDER))

    def check(self, integration_id: IntegrationId) -> IntegrationHealth:
        fn = getattr(self, f"_check_{integration_id}", None) if integration_id in ORDER else None
        if fn is None:
            raise NotFound("integration")
        started = time.monotonic()
        try:
            status, detail, timed = fn()
        except Exception:                                   # a check must never break the endpoint
            log.exception("health check %s raised", integration_id)
            status, detail, timed = "fail", "check failed unexpectedly", False
        ms = int((time.monotonic() - started) * 1000) if timed else None
        return IntegrationHealth(id=integration_id, status=status, detail=detail, checked_at=self._clock(),
                                 latency_ms=ms)

    # ------------------------------------------------------------------ the checks: (status, detail, timed)
    def _check_defectdojo(self):
        try:
            n = self._dojo.ping()
        except UpstreamUnavailable as e:
            text = _REASON_TEXT[e.reason]
            if e.reason == "not_configured":
                text = f"{getattr(self._s.dojo, 'token_env', 'DOJO_TOKEN')} is not set"
            return "fail", text, True
        return "ok", f"reachable, token valid, {n} product(s) visible", True

    def _check_dependency_track(self):
        cfg = self._s.dtrack
        if not cfg:
            return "disabled", "not enabled (SBOMs are kept, nothing is uploaded)", False
        env = cfg.get("token_env", "DT_TOKEN")
        key = self._sec.get(env)
        if not key or not cfg.get("url"):
            return "warn", f"{env} or dtrack.url is not set", False
        from aspm.dtrack import DTrackClient, DTrackError
        factory = self._dt_factory or (lambda url, k, verify: DTrackClient(url, k, verify, timeout=self._timeout))
        try:
            n = factory(cfg["url"], key, cfg.get("verify_tls", True)).ping()
        except DTrackError as e:
            return "warn", _REASON_TEXT[classify_text(str(e))], True
        except Exception:
            return "warn", _REASON_TEXT["unreachable"], True
        return "ok", f"reachable, key valid, {n} project(s)", True

    def _manifest_names(self) -> set[str]:
        from aspm.manifests import load_manifests
        return set(load_manifests(self._s.tools_dir)[0])

    def _check_wazuh(self):
        """Indexer (vulnerabilities) and, when configured, the manager API (agents). Without the API the agent
        part is reported as not configured in the detail; the status stays the indexer's."""
        w = {n: self._sec.get(n) for n in ("WAZUH_INDEXER_URL", "WAZUH_USER", "WAZUH_PASS")}
        a = {n: self._sec.get(n) for n in ("WAZUH_API_URL", "WAZUH_API_USER", "WAZUH_API_PASS")}
        if "wazuh" not in self._manifest_names() and not any(w.values()) and not any(a.values()):
            return "disabled", "the wazuh scan tool is not enabled and no Wazuh connection is configured", False
        from aspm.pull import PullError, tls_setting, wazuh_ping
        verify = tls_setting(self._s)
        status, parts, timed = "ok", [], False
        if not all(w.values()):
            status = "warn"
            parts.append("indexer: WAZUH_INDEXER_URL, WAZUH_USER and WAZUH_PASS are not all set")
        else:
            timed = True
            ping = self._wazuh_ping or wazuh_ping
            try:
                n = ping(w["WAZUH_INDEXER_URL"], w["WAZUH_USER"], w["WAZUH_PASS"], verify=verify)
                if n:
                    parts.append(f"indexer reachable, {n} vulnerability document(s) visible")
                else:
                    status = "warn"
                    parts.append("indexer reachable, but no vulnerability documents are visible")
            except PullError as e:
                status = "warn"
                parts.append("indexer " + _REASON_TEXT[classify_text(str(e))])
            except Exception:
                status = "warn"
                parts.append("indexer " + _REASON_TEXT["unreachable"])
        if all(a.values()):
            timed = True
            try:
                if self._wazuh_api_ping:
                    n = self._wazuh_api_ping(a["WAZUH_API_URL"], a["WAZUH_API_USER"], a["WAZUH_API_PASS"], verify)
                else:
                    from .wazuh_client import ReadWazuhManagerAPI
                    n = ReadWazuhManagerAPI(a["WAZUH_API_URL"], a["WAZUH_API_USER"], a["WAZUH_API_PASS"], verify,
                                            self._timeout).get("/agents", limit=1)["total_affected_items"]
                parts.append(f"agent API reachable, {n} agent(s)")
            except UpstreamUnavailable as e:
                status = "warn"
                parts.append("agent API " + _REASON_TEXT[e.reason])
            except Exception:
                status = "warn"
                parts.append("agent API " + _REASON_TEXT["unreachable"])
        else:
            parts.append("agent API not configured (agents unavailable)")
        return status, "; ".join(parts), timed

    def _check_docker(self):
        return "unknown", "not checked from the API process", False

    def _check_gvm(self):
        if "gvm" not in self._manifest_names():
            return "disabled", "the gvm scan tool is not enabled", False
        g = self._s.gvm or {}
        if not g:
            return "warn", "no gvm block in the configuration", False
        compose = Path(g.get("compose_dir") or "") / "docker-compose.yml"
        try:
            import gvm  # noqa: F401
            lib = True
        except ImportError:
            lib = False
        problems = [m for ok, m in ((compose.exists(), "compose file not found"),
                                    (bool(self._sec.get("GVM_USER") and self._sec.get("GVM_PASS")),
                                     "GVM_USER/GVM_PASS not set"),
                                    (lib, "python-gvm not installed")) if not ok]
        return ("warn", "; ".join(problems), False) if problems else ("ok", "configured", False)

    def _check_smtp(self):
        from aspm.notify import Notifier
        if Notifier(self._s).configured():
            return "ok", "SMTP and recipients configured", False
        return "disabled", "not configured (alerts only go to the alerts log)", False

    def _state_conn(self) -> sqlite3.Connection:
        path = Path(self._s.state_db)
        if not path.exists():
            raise FileNotFoundError("state database")
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        return conn

    def _check_feeds(self):
        from aspm.feeds import feed_ages
        try:
            conn = self._state_conn()
            try:
                ages = feed_ages(conn)
            finally:
                conn.close()
        except Exception:
            return "warn", "feed status unavailable", False
        if not ages:
            return "warn", "EPSS/KEV feeds not fetched yet", False
        oldest = max(ages.values())
        if oldest > 72:
            return "warn", f"oldest feed {oldest:.0f} h old (stale, over 3 days)", False
        return "ok", f"oldest feed {oldest:.0f} h old", False

    def _check_state_db(self):
        try:
            conn = self._state_conn()
            try:
                conn.execute("SELECT 1 FROM runs LIMIT 1")
            finally:
                conn.close()
        except FileNotFoundError:
            return "fail", "state database not found", False
        except Exception:
            return "fail", "state database cannot be read", False
        return "ok", "readable", False
