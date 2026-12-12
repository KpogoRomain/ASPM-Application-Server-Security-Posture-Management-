"""test -> engagement -> product index (INSPECT / mapping-rules: a Dojo finding only has `test`, an integer).

Built from /tests/ and /engagements/ with a few paged calls, cached for a TTL, never one call per finding.
Product names come from the orchestrator's asset cache (`assets.json`, read only); a product missing from it is
fetched once by id and cached. A test that is not in the index (created since the last refresh) triggers at most
one refresh per MISS_REFRESH_SECONDS, then a single lookup by id.  [VERIFY] field names against the live API:
tests carry `engagement` (id) and engagements carry `product` (id) in the recorded samples.
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional

from .interfaces import Environment, NotFound

log = logging.getLogger("aspm_api.adapters.dojo")

ENV_SUFFIX: dict[str, Environment] = {"prod": "production", "preprod": "preproduction"}
MISS_REFRESH_SECONDS = 20.0
NEGATIVE_TTL = 60.0


def split_engagement(name: str) -> tuple[str, Optional[Environment]]:
    """`<tool>-<env>` -> (origin, environment). The tool part keeps hyphens as underscores (dependency-track-prod ->
    dependency_track). A name that does not end in -prod or -preprod gives (name, None)."""
    head, sep, tail = (name or "").rpartition("-")
    if sep and head and tail in ENV_SUFFIX:
        return head.replace("-", "_"), ENV_SUFFIX[tail]
    return name or "", None


@dataclass(frozen=True)
class Resolved:
    engagement_id: int
    engagement_name: str
    product_id: int
    product_name: str


class DojoIndex:
    def __init__(self, client: Any, asset_names: Callable[[], dict[int, str]], *, ttl: float = 300.0,
                 clock: Callable[[], float] = time.monotonic):
        self._c, self._names, self._ttl, self._clock = client, asset_names, ttl, clock
        self._lock = threading.RLock()
        self._tests: dict[int, int] = {}
        self._engs: dict[int, tuple[str, int]] = {}
        self._products: dict[int, str] = {}
        self._loaded_at: Optional[float] = None
        self._negative: dict[int, float] = {}

    # ------------------------------------------------------------------ loading
    def _refresh(self) -> None:
        tests, engs = {}, {}
        for t in self._c.paged("/api/v2/tests/", page=200):
            if t.get("id") is not None and t.get("engagement") is not None:
                tests[int(t["id"])] = int(t["engagement"])
        for e in self._c.paged("/api/v2/engagements/", page=200):
            if e.get("id") is not None and e.get("product") is not None:
                engs[int(e["id"])] = (str(e.get("name") or ""), int(e["product"]))
        try:
            names = dict(self._names() or {})
        except Exception:                                   # asset cache unreadable: fall back to per-id lookups
            log.warning("asset cache could not be read; product names are looked up one by one")
            names = {}
        self._tests, self._engs = tests, engs
        self._products = {**self._products, **names}
        self._loaded_at = self._clock()
        self._negative.clear()

    def _ensure_fresh(self) -> None:
        if self._loaded_at is None or self._clock() - self._loaded_at > self._ttl:
            self._refresh()

    def _product_name(self, pid: int) -> Optional[str]:
        if pid in self._products:
            return self._products[pid]
        try:
            data = self._c.get(f"/api/v2/products/{pid}/")
        except NotFound:
            return None
        name = data.get("name")
        if name:
            self._products[pid] = str(name)
        return self._products.get(pid)

    def _build(self, test_id: int) -> Optional[Resolved]:
        eid = self._tests.get(test_id)
        if eid is None or eid not in self._engs:
            return None
        ename, pid = self._engs[eid]
        pname = self._product_name(pid)
        return Resolved(eid, ename, pid, pname) if pname else None

    def _fetch_single(self, test_id: int) -> Optional[Resolved]:
        if self._negative.get(test_id, 0) > self._clock():
            return None
        try:
            t = self._c.get(f"/api/v2/tests/{test_id}/")
            eid = int(t["engagement"])
            if eid not in self._engs:
                e = self._c.get(f"/api/v2/engagements/{eid}/")
                self._engs[eid] = (str(e.get("name") or ""), int(e["product"]))
            self._tests[test_id] = eid
        except (NotFound, KeyError, TypeError, ValueError):
            self._negative[test_id] = self._clock() + NEGATIVE_TTL
            return None
        return self._build(test_id)

    # ------------------------------------------------------------------ queries
    def resolve_many(self, test_ids: Iterable[Any]) -> dict[int, Resolved]:
        ids = {int(i) for i in test_ids if i is not None}
        out: dict[int, Resolved] = {}
        with self._lock:
            self._ensure_fresh()
            missing = []
            for i in ids:
                r = self._build(i)
                (out.__setitem__(i, r) if r else missing.append(i))
            if missing and self._clock() - (self._loaded_at or 0) > MISS_REFRESH_SECONDS:
                self._refresh()
                still = []
                for i in missing:
                    r = self._build(i)
                    (out.__setitem__(i, r) if r else still.append(i))
                missing = still
            for i in missing:
                r = self._fetch_single(i)
                if r:
                    out[i] = r
        return out

    def resolve(self, test_id: Any) -> Optional[Resolved]:
        if test_id is None:
            return None
        return self.resolve_many([test_id]).get(int(test_id))

    def product_id(self, name: str) -> Optional[int]:
        with self._lock:
            self._ensure_fresh()
            for pid, n in self._products.items():
                if n == name:
                    return pid
            p = self._c.product_by_name(name)          # orchestrator client method; None when there is no such product
            if p and p.get("id") is not None:
                self._products[int(p["id"])] = str(p["name"])
                return int(p["id"])
            return None

    def engagements(self, *, origin: Optional[str] = None, environment: Optional[str] = None,
                    product_id: Optional[int] = None) -> list[int]:
        with self._lock:
            self._ensure_fresh()
            out = []
            for eid, (name, pid) in self._engs.items():
                if product_id is not None and pid != product_id:
                    continue
                o, e = split_engagement(name)
                if origin is not None and o != origin:
                    continue
                if environment is not None and e != environment:
                    continue
                out.append(eid)
            return sorted(out)
