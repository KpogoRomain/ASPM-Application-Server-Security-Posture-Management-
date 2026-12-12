"""Minimal DefectDojo API client (read side for phase 2)."""
from __future__ import annotations

import os
from datetime import date, timedelta
from pathlib import Path
from typing import Optional, Any, Iterator

import requests

from .models import Settings


class DojoError(RuntimeError):
    pass


class DojoClient:
    def __init__(self, url: str, token: str, verify: bool = True, timeout: int = 60):
        self.base = url.rstrip("/")
        self.s = requests.Session()
        self.s.headers["Authorization"] = f"Token {token}"
        self.s.verify = verify
        self.timeout = timeout

    @classmethod
    def from_settings(cls, settings: Settings) -> "DojoClient":
        token = os.environ.get(settings.dojo.token_env)
        if not token:
            raise DojoError(f"environment variable {settings.dojo.token_env} is not set")
        return cls(settings.dojo.url, token, settings.dojo.verify_tls)

    def get(self, path: str, **params: Any) -> dict:
        try:
            r = self.s.get(self.base + path, params=params, timeout=self.timeout)
        except requests.RequestException as e:
            raise DojoError(f"cannot reach Dojo at {self.base}: {e}") from e
        if r.status_code == 401:
            raise DojoError("Dojo rejected the token (401)")
        if r.status_code == 403:
            raise DojoError(f"permission denied on {path} (403)")
        if r.status_code >= 400:
            raise DojoError(f"{path} -> HTTP {r.status_code}: {r.text[:200]}")
        return r.json()

    def paged(self, path: str, page: int = 100, **params: Any) -> Iterator[dict]:
        offset = 0
        while True:
            data = self.get(path, limit=page, offset=offset, **params)
            results = data.get("results", [])
            yield from results
            offset += page
            if not results or offset >= data.get("count", 0):
                return

    def ping(self) -> int:
        """Return the number of visible products (proves URL + token + permission)."""
        return int(self.get("/api/v2/products/", limit=1).get("count", 0))

    def products(self) -> list[dict]:
        return list(self.paged("/api/v2/products/"))

    def product_type_names(self) -> dict[int, str]:
        return {pt["id"]: pt["name"] for pt in self.paged("/api/v2/product_types/")}

    def post_file(self, path: str, data: dict, file_path: Path) -> tuple[int, Any]:
        """Multipart upload used by import/reimport. Returns (status, json)."""
        try:
            with open(file_path, "rb") as fh:
                r = self.s.post(self.base + path, data=data,
                                files={"file": (Path(file_path).name, fh)},
                                timeout=max(self.timeout, 900))
        except requests.RequestException as e:
            raise DojoError(f"upload to Dojo failed: {e}") from e
        if r.status_code == 401:
            raise DojoError("Dojo rejected the token (401)")
        try:
            body = r.json()
        except ValueError:
            body = {"raw": r.text[:300]}
        return r.status_code, body

    def active_findings(self, test_id: int) -> int:
        return int(self.get("/api/v2/findings/", test=test_id, active="true", limit=1)
                   .get("count", 0))

    def patch_finding(self, finding_id: int, body: dict) -> dict:
        try:
            r = self.s.patch(f"{self.base}/api/v2/findings/{finding_id}/", json=body,
                             timeout=self.timeout)
        except requests.RequestException as e:
            raise DojoError(f"cannot reach Dojo: {e}") from e
        if r.status_code >= 400:
            raise DojoError(f"PATCH finding {finding_id} -> HTTP {r.status_code}: {r.text[:200]}")
        return r.json()

    def post_json(self, path: str, body: dict) -> dict:
        try:
            r = self.s.post(self.base + path, json=body, timeout=self.timeout)
        except requests.RequestException as e:
            raise DojoError(f"cannot reach Dojo: {e}") from e
        if r.status_code == 401:
            raise DojoError("Dojo rejected the token (401)")
        if r.status_code >= 400:
            raise DojoError(f"POST {path} -> HTTP {r.status_code}: {r.text[:300]}")
        return r.json()

    # ---- asset management (aspm assets add / edit / scan-add ...) ------------------------------------------
    PERM_HINT = ("permission denied: creating or editing assets needs a Dojo role that can edit products "
                 "(the ASPM service account needs the Maintainer global role: re-run ./setup.sh and answer yes to asset management, "
                 "or run this command with --ask-token and an administrator's API token)")

    def _write(self, method: str, path: str, body: dict) -> dict:
        try:
            r = self.s.request(method, self.base + path, json=body, timeout=self.timeout)
        except requests.RequestException as e:
            raise DojoError(f"cannot reach Dojo: {e}") from e
        if r.status_code == 401:
            raise DojoError("Dojo rejected the token (401)")
        if r.status_code == 403:
            raise DojoError(self.PERM_HINT)
        if r.status_code >= 400:
            raise DojoError(f"{method} {path} -> HTTP {r.status_code}: {r.text[:300]}")
        return r.json()

    def product_by_name(self, name: str) -> Optional[dict]:
        """The full product (description, tags, criticality ...) with exactly this name, or None."""
        for p in self.paged("/api/v2/products/", name=name):
            if p.get("name") == name:
                return p
        return None

    def product_type_id(self, name: str) -> int:
        for pt in self.paged("/api/v2/product_types/", name=name):
            if pt.get("name") == name:
                return int(pt["id"])
        raise DojoError(f"product type {name!r} does not exist in DefectDojo (setup.sh creates it; or add it under Configuration)")

    def create_product(self, payload: dict) -> dict:
        return self._write("POST", "/api/v2/products/", payload)

    def update_product(self, product_id: int, body: dict) -> dict:
        return self._write("PATCH", f"/api/v2/products/{product_id}/", body)

    def ensure_cicd_engagement(self, product_name: str, name: str,
                               today: date | None = None) -> int:
        """ID of the product's CI/CD engagement `name`; created when missing.
        Dependency-Track pushes its findings into an engagement of this kind."""
        prods = [p for p in self.paged("/api/v2/products/", name=product_name)
                 if p.get("name") == product_name]
        if not prods:
            raise DojoError(f"product {product_name!r} not found in Dojo")
        pid = prods[0]["id"]
        for e in self.paged("/api/v2/engagements/", product=pid, name=name):
            if e.get("name") == name:
                return int(e["id"])
        d = today or date.today()
        created = self.post_json("/api/v2/engagements/", {
            "name": name, "product": pid, "engagement_type": "CI/CD",
            "status": "In Progress", "target_start": d.isoformat(),
            "target_end": (d + timedelta(days=3650)).isoformat(),
            "deduplication_on_engagement": True,
            "description": "Created by the ASPM orchestrator for the Dependency-Track push."})
        return int(created["id"])
