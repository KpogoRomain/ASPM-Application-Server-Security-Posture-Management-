"""Dependency-Track client (SBOM upload). API key via header X-Api-Key."""
from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Optional

import requests

from .models import Settings


class DTrackError(RuntimeError):
    pass


class DTrackClient:
    def __init__(self, url: str, api_key: str, verify: bool = True, timeout: int = 120):
        self.base = url.rstrip("/")
        self.s = requests.Session()
        self.s.headers["X-Api-Key"] = api_key
        self.s.verify = verify
        self.timeout = timeout

    @classmethod
    def from_settings(cls, settings: Settings) -> "DTrackClient":
        cfg = settings.dtrack or {}
        env = cfg.get("token_env", "DT_TOKEN")
        if not cfg.get("url"):
            raise DTrackError("dtrack.url is not set in config/aspm.yml")
        key = os.environ.get(env)
        if not key:
            raise DTrackError(f"environment variable {env} is not set")
        return cls(cfg["url"], key, cfg.get("verify_tls", True))

    def _call(self, method: str, path: str, **kw) -> requests.Response:
        try:
            r = self.s.request(method, self.base + path, timeout=self.timeout, **kw)
        except requests.RequestException as e:
            raise DTrackError(f"cannot reach Dependency-Track at {self.base}: {e}") from e
        if r.status_code == 401:
            raise DTrackError("Dependency-Track rejected the API key (401)")
        if r.status_code == 403:
            raise DTrackError("API key lacks permission (403): its team needs BOM_UPLOAD "
                              "and PROJECT_CREATION_UPLOAD (linking to DefectDojo also needs "
                              "PORTFOLIO_MANAGEMENT and VIEW_PORTFOLIO)")
        return r

    def ping(self) -> int:
        """Number of visible projects; proves URL + key + read permission."""
        r = self._call("GET", "/api/v1/project", params={"pageSize": 1})
        if r.status_code >= 400:
            raise DTrackError(f"project list -> HTTP {r.status_code}: {r.text[:200]}")
        return int(r.headers.get("X-Total-Count", 0))

    def upload_bom(self, name: str, version: str, bom_path: Path) -> Optional[str]:
        """Upload a CycloneDX BOM; the project is created if missing. Returns the processing token."""
        with open(bom_path, "rb") as fh:
            r = self._call("POST", "/api/v1/bom",
                           data={"projectName": name, "projectVersion": version, "autoCreate": "true"},
                           files={"bom": (Path(bom_path).name, fh, "application/json")})
        if r.status_code != 200:
            raise DTrackError(f"BOM upload for {name} {version} -> HTTP {r.status_code}: {r.text[:300]}")
        try:
            return r.json().get("token")
        except ValueError:
            return None

    # -- project lookup and properties (DefectDojo link) -------------------
    def lookup_project(self, name: str, version: str, retries: int = 3,
                       delay: float = 2.0) -> Optional[str]:
        """UUID of project name+version, or None. Retries briefly: right after a BOM upload the
        project may take a moment to appear."""
        for i in range(max(1, retries)):
            r = self._call("GET", "/api/v1/project/lookup",
                           params={"name": name, "version": version})
            if r.status_code == 200:
                return r.json().get("uuid")
            if r.status_code != 404:
                raise DTrackError(f"project lookup {name} {version} -> HTTP {r.status_code}: "
                                  f"{r.text[:200]}")
            if i < retries - 1:
                time.sleep(delay)
        return None

    def project_properties(self, uuid: str) -> list:
        r = self._call("GET", f"/api/v1/project/{uuid}/property")
        if r.status_code != 200:
            raise DTrackError(f"project properties -> HTTP {r.status_code}: {r.text[:200]}")
        body = r.json()
        return body if isinstance(body, list) else []

    def ensure_property(self, uuid: str, group: str, name: str, value: str,
                        ptype: str = "STRING") -> str:
        """Idempotent: returns 'unchanged' | 'created' | 'updated'.
        [VERIFY] DT semantics: PUT creates a property, POST updates an existing one."""
        cur = next((p for p in self.project_properties(uuid)
                    if p.get("groupName") == group and p.get("propertyName") == name), None)
        if cur is not None:
            have = str(cur.get("propertyValue"))
            same = have.lower() == value.lower() if ptype == "BOOLEAN" else have == value
            if same:
                return "unchanged"
        body = {"groupName": group, "propertyName": name, "propertyValue": value,
                "propertyType": ptype}
        r = self._call("POST" if cur is not None else "PUT",
                       f"/api/v1/project/{uuid}/property", json=body)
        if r.status_code not in (200, 201):
            raise DTrackError(f"set property {name} -> HTTP {r.status_code}: {r.text[:200]}")
        return "updated" if cur is not None else "created"


_TAG = re.compile(r":[^/:@]+$")


def split_project(project: str, default_version: str) -> tuple[str, str]:
    """'asset/nginx:1.25' -> ('asset/nginx', '1.25'); 'asset/repo' -> ('asset/repo', default).
    A new image tag becomes a new VERSION of the same project, so history is kept."""
    m = _TAG.search(project)
    if m:
        return project[:m.start()], project[m.start() + 1:]
    return project, default_version
