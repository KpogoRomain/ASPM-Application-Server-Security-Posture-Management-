"""EPSS and CISA KEV feeds: download, validate, cache, load.  [VERIFY URLs at first use]"""
from __future__ import annotations

import csv
import gzip
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import requests

from .models import Settings
from .state import now_iso

EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class FeedError(Exception):
    pass


@dataclass
class Feeds:
    epss: dict[str, tuple[float, float]] = field(default_factory=dict)    # cve -> (score, percentile)
    kev: dict[str, dict] = field(default_factory=dict)                    # cve -> {date, ransomware}


def cache_dir(settings: Settings) -> Path:
    return settings.data_dir / "cache"


def parse_epss(path: Path) -> dict[str, tuple[float, float]]:
    out: dict[str, tuple[float, float]] = {}
    with gzip.open(path, "rt", newline="") as fh:
        rows = (line for line in fh if not line.startswith("#"))      # leading '#model_version' line
        reader = csv.reader(rows)
        header = [h.strip().lower() for h in next(reader)]
        try:
            ic, ie, ip = header.index("cve"), header.index("epss"), header.index("percentile")
        except ValueError:
            raise FeedError(f"unexpected EPSS header: {header}")
        for row in reader:
            if len(row) > max(ic, ie, ip):
                try:
                    out[row[ic].strip().upper()] = (float(row[ie]), float(row[ip]))
                except ValueError:
                    continue
    return out


def parse_kev(path: Path) -> dict[str, dict]:
    data = json.loads(Path(path).read_text())
    out = {}
    for v in data.get("vulnerabilities", []):
        out[v["cveID"].strip().upper()] = {
            "date": v.get("dateAdded"),
            "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"}
    return out


def _download(url: str, dest: Path, session: requests.Session) -> None:
    """Stream url into dest (a temp file). Raises FeedError on any network problem."""
    try:
        with session.get(url, stream=True, timeout=120) as r:
            r.raise_for_status()
            with open(dest, "wb") as fh:
                for chunk in r.iter_content(65536):
                    fh.write(chunk)
    except requests.RequestException as e:
        Path(dest).unlink(missing_ok=True)
        raise FeedError(f"download failed for {url}: {e}") from e


def refresh_feeds(settings: Settings, conn, session: Optional[requests.Session] = None,
                  min_epss: int = 50_000, min_kev: int = 500,
                  urls: tuple[str, str] = (EPSS_URL, KEV_URL)) -> list[str]:
    """Download both feeds, validate them, and replace the cache atomically.
    A bad download never replaces a good cache. Returns messages; raises FeedError
    only if BOTH feeds failed."""
    session = session or requests.Session()
    d = cache_dir(settings)
    d.mkdir(parents=True, exist_ok=True)
    msgs, failures = [], 0
    for name, url, loader, minimum in (("epss", urls[0], parse_epss, min_epss),
                                       ("kev", urls[1], parse_kev, min_kev)):
        dest = d / ("epss.csv.gz" if name == "epss" else "kev.json")
        tmp = dest.with_suffix(dest.suffix + ".new")
        try:
            _download(url, tmp, session)
            count = len(loader(tmp))
            if count < minimum:
                raise FeedError(f"only {count} records (expected >= {minimum}); keeping old cache")
            os.replace(tmp, dest)
            conn.execute("INSERT INTO feed_state(feed,fetched_at,checksum,record_count) VALUES(?,?,?,?) "
                         "ON CONFLICT(feed) DO UPDATE SET fetched_at=excluded.fetched_at, "
                         "checksum=excluded.checksum, record_count=excluded.record_count",
                         (name, now_iso(), str(dest.stat().st_size), count))
            conn.commit()
            msgs.append(f"{name}: {count} records refreshed")
        except (FeedError, requests.RequestException, ValueError, OSError, EOFError) as e:
            tmp.unlink(missing_ok=True)
            failures += 1
            msgs.append(f"{name}: REFRESH FAILED ({e}); using cached copy if present")
    if failures == 2:
        raise FeedError("; ".join(msgs))
    return msgs


def load_feeds(settings: Settings) -> Feeds:
    d = cache_dir(settings)
    epss_p, kev_p = d / "epss.csv.gz", d / "kev.json"
    if not epss_p.exists() or not kev_p.exists():
        raise FeedError("feed cache missing: run `aspm enrich refresh`")
    return Feeds(parse_epss(epss_p), parse_kev(kev_p))


def feed_ages(conn) -> dict[str, float]:
    """Hours since each feed was fetched."""
    out = {}
    for r in conn.execute("SELECT feed, fetched_at, record_count FROM feed_state"):
        t = datetime.fromisoformat(r["fetched_at"])
        out[r["feed"]] = (datetime.now(timezone.utc) - t).total_seconds() / 3600
    return out
