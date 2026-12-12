"""Executive report files in data/reports (CONTRACTS-001 5.8 and 8.5).

Standard library only. Files are named by the orchestrator (report_render.basename + language + extension):

    aspm-report-2026-Q3-en.pdf       quarter  (the last COMPLETED calendar quarter)
    aspm-report-2026-11-fr.html      month
    aspm-report-90d-2026-12-01-en.pdf   the 90 days ENDING on that date

The id of a report is its file stem. The API never accepts a path: a request carries an id, the id is checked
against a strict pattern, and the file is then found by LISTING the folder and comparing stems, so no part of the
request ever reaches a filesystem call. Symlinks and other non-regular files are ignored.

Sample reports: the orchestrator gives a sample report the same name as a real one and marks nothing inside it.
The API therefore keeps a small index of the sample files IT generated (`.sample-index.json` in the same folder).
An entry counts only while the file still has the modification time recorded at that moment, so a real report
generated later under the same name is never shown as a sample.
"""
from __future__ import annotations

import calendar
import json
import os
import re
import tempfile
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from ..timeutil import to_z

SAMPLE_INDEX = ".sample-index.json"
_LANG = r"(?P<lang>en|fr)"
_EXT = r"\.(?P<ext>pdf|html)"
_PATTERNS = (
    ("quarter", re.compile(rf"^aspm-report-(?P<year>\d{{4}})-Q(?P<q>[1-4])-{_LANG}{_EXT}$")),
    ("month", re.compile(rf"^aspm-report-(?P<year>\d{{4}})-(?P<m>0[1-9]|1[0-2])-{_LANG}{_EXT}$")),
    ("90d", re.compile(rf"^aspm-report-90d-(?P<as_of>\d{{4}}-\d{{2}}-\d{{2}})-{_LANG}{_EXT}$")),
)
ID_PATTERN = re.compile(r"^aspm-report-[0-9A-Za-z-]{1,40}-(en|fr)$")


@dataclass(frozen=True)
class ReportInfo:
    id: str
    path: Path
    ext: str
    meta: dict[str, Any]          # openapi ReportFile


def parse_name(name: str) -> Optional[dict[str, Any]]:
    """{period_kind, period_start, period_end, language, format} from a file name, or None if it is not one of ours."""
    for kind, rx in _PATTERNS:
        m = rx.match(name)
        if not m:
            continue
        g = m.groupdict()
        try:
            if kind == "quarter":
                year, q = int(g["year"]), int(g["q"])
                last = 3 * q
                start, end = date(year, last - 2, 1), date(year, last, calendar.monthrange(year, last)[1])
            elif kind == "month":
                year, mon = int(g["year"]), int(g["m"])
                start, end = date(year, mon, 1), date(year, mon, calendar.monthrange(year, mon)[1])
            else:
                end = date.fromisoformat(g["as_of"])
                start = end - timedelta(days=89)
        except ValueError:
            return None
        return {"period_kind": kind, "period_start": start.isoformat(), "period_end": end.isoformat(),
                "language": g["lang"], "format": g["ext"]}
    return None


# ---------------------------------------------------------------- sample index
def _index_path(reports_dir: Path) -> Path:
    return Path(reports_dir) / SAMPLE_INDEX


def read_sample_index(reports_dir: Path) -> dict[str, int]:
    """{file name: mtime_ns recorded when the API generated it as a sample}. Unreadable index = empty."""
    try:
        data = json.loads(_index_path(reports_dir).read_text(encoding="utf-8"))
        return {k: int(v) for k, v in data.items() if isinstance(k, str)}
    except (OSError, ValueError, TypeError, AttributeError):
        return {}


def mark_sample(reports_dir: Path, names: Iterable[str]) -> None:
    """Record that these files, as they are now, are sample reports. Entries of files that vanished are dropped."""
    d = Path(reports_dir)
    index = {k: v for k, v in read_sample_index(d).items() if (d / k).is_file()}
    for name in names:
        try:
            index[name] = (d / name).stat().st_mtime_ns
        except OSError:
            continue
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".sample-index.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(index, fh, sort_keys=True)
        os.replace(tmp, _index_path(d))
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------- listing and lookup
def scan(reports_dir: Path) -> list[ReportInfo]:
    """Every report file of the folder, newest first. For one stem with both formats the PDF wins (the id is the
    stem, so two files cannot both be addressed). Never raises for a missing folder."""
    d = Path(reports_dir)
    try:
        entries = list(os.scandir(d))
    except OSError:
        return []
    samples = read_sample_index(d)
    best: dict[str, ReportInfo] = {}
    for e in entries:
        meta = parse_name(e.name)
        if meta is None or e.is_symlink() or not e.is_file(follow_symlinks=False):
            continue
        st = e.stat(follow_symlinks=False)
        stem = e.name.rsplit(".", 1)[0]
        info = ReportInfo(stem, Path(e.path), meta["format"], {
            "id": stem, **meta, "size_bytes": st.st_size,
            "created_at": to_z(datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)),
            "sample": samples.get(e.name) == st.st_mtime_ns})
        current = best.get(stem)
        if current is None or (info.ext == "pdf" and current.ext != "pdf"):
            best[stem] = info
    return sorted(best.values(), key=lambda r: (r.meta["created_at"], r.id), reverse=True)


def find(reports_dir: Path, report_id: str) -> Optional[ReportInfo]:
    """The report with this id, or None. The id is validated, then matched against the listing."""
    if not isinstance(report_id, str) or not ID_PATTERN.match(report_id):
        return None
    return next((r for r in scan(reports_dir) if r.id == report_id), None)


def stems_present(reports_dir: Path, file_names: Iterable[str]) -> list[str]:
    """Which of these planned files collide, by stem (either format), with a file that exists now."""
    stems = {n.rsplit(".", 1)[0] for n in file_names}
    d = Path(reports_dir)
    try:
        existing = {e.name.rsplit(".", 1)[0] for e in os.scandir(d) if parse_name(e.name)}
    except OSError:
        return []
    return sorted(stems & existing)
