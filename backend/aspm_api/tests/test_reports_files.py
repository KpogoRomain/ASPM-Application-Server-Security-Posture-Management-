"""Report files: listing, lookup by id only, sample flagging. Real temporary folders."""
import os
from datetime import date
from pathlib import Path

import pytest

from aspm_api.reports import files
from aspm_api.reports.files import ID_PATTERN, find, mark_sample, parse_name, read_sample_index, scan, stems_present
from aspm_api.tests.openapi_check import assert_conforms


def touch(d: Path, name: str, content=b"%PDF-1.4 fake", mtime=None):
    p = d / name
    p.write_bytes(content)
    if mtime is not None:
        os.utime(p, (mtime, mtime))
    return p


# ------------------------------------------------------------------ names
def test_parse_quarter_month_and_90d():
    q = parse_name("aspm-report-2026-Q3-en.pdf")
    assert q == {"period_kind": "quarter", "period_start": "2026-07-01", "period_end": "2026-09-30", "language": "en", "format": "pdf"}
    assert parse_name("aspm-report-2026-Q1-fr.html")["period_end"] == "2026-03-31"
    assert parse_name("aspm-report-2026-Q4-en.pdf")["period_end"] == "2026-12-31"
    m = parse_name("aspm-report-2026-02-fr.html")
    assert (m["period_kind"], m["period_start"], m["period_end"], m["language"], m["format"]) == ("month", "2026-02-01", "2026-02-28", "fr", "html")
    assert parse_name("aspm-report-2024-02-en.pdf")["period_end"] == "2024-02-29"          # leap year
    d = parse_name("aspm-report-90d-2026-12-01-en.pdf")
    assert (d["period_kind"], d["period_start"], d["period_end"]) == ("90d", "2026-09-03", "2026-12-01")
    assert (date.fromisoformat(d["period_end"]) - date.fromisoformat(d["period_start"])).days == 89


@pytest.mark.parametrize("name", ["aspm-report-2026-Q5-en.pdf", "aspm-report-2026-13-en.pdf", "aspm-report-2026-00-en.pdf",
                                  "aspm-report-2026-Q3-de.pdf", "aspm-report-2026-Q3-en.txt", "aspm-report-2026-Q3-en.pdf.bak",
                                  "report-2026-Q3-en.pdf", "aspm-report-90d-2026-02-30-en.pdf", "../aspm-report-2026-Q3-en.pdf",
                                  "aspm-report-2026-Q3-en", ".sample-index.json", "README.md"])
def test_names_that_are_not_ours_are_not_reports(name):
    assert parse_name(name) is None


def test_every_valid_name_has_a_valid_id():
    for n in ("aspm-report-2026-Q3-en.pdf", "aspm-report-2026-11-fr.html", "aspm-report-90d-2026-12-01-en.pdf"):
        assert ID_PATTERN.match(n.rsplit(".", 1)[0]), n


# ------------------------------------------------------------------ listing
def test_listing_shape_order_and_contract(tmp_path):
    touch(tmp_path, "aspm-report-2026-Q2-en.pdf", mtime=1_700_000_000)
    touch(tmp_path, "aspm-report-2026-Q3-en.pdf", b"x" * 1234, mtime=1_760_000_000)
    touch(tmp_path, "aspm-report-2026-11-fr.html", b"<html>", mtime=1_765_000_000)
    items = scan(tmp_path)
    assert [i.id for i in items] == ["aspm-report-2026-11-fr", "aspm-report-2026-Q3-en", "aspm-report-2026-Q2-en"]   # newest first
    for i in items:
        assert_conforms(i.meta, "ReportFile")
    q3 = next(i for i in items if i.id.endswith("Q3-en"))
    assert q3.meta["size_bytes"] == 1234 and q3.meta["sample"] is False and q3.meta["created_at"].endswith("Z")


def test_only_report_files_are_listed_and_odd_entries_are_ignored(tmp_path):
    touch(tmp_path, "aspm-report-2026-Q3-en.pdf")
    touch(tmp_path, "notes.txt"); touch(tmp_path, "aspm-report-2026-Q9-en.pdf"); touch(tmp_path, ".hidden.pdf")
    (tmp_path / "aspm-report-2026-Q2-en.pdf").mkdir()                       # a directory with a report name
    outside = tmp_path.parent / "outside-secret.pdf"
    outside.write_bytes(b"secret")
    os.symlink(outside, tmp_path / "aspm-report-2026-Q1-en.pdf")            # a symlink with a report name
    assert [i.id for i in scan(tmp_path)] == ["aspm-report-2026-Q3-en"]
    assert find(tmp_path, "aspm-report-2026-Q1-en") is None and find(tmp_path, "aspm-report-2026-Q2-en") is None


def test_pdf_wins_when_both_formats_exist_for_one_id(tmp_path):
    touch(tmp_path, "aspm-report-2026-Q3-en.html", b"<h>"); touch(tmp_path, "aspm-report-2026-Q3-en.pdf", b"%PDF")
    (item,) = scan(tmp_path)
    assert item.ext == "pdf" and item.meta["format"] == "pdf"


def test_missing_or_unreadable_folder_is_an_empty_list(tmp_path):
    assert scan(tmp_path / "does-not-exist") == []
    assert find(tmp_path / "does-not-exist", "aspm-report-2026-Q3-en") is None


# ------------------------------------------------------------------ lookup by id, never by path
@pytest.mark.parametrize("bad_id", ["../etc/passwd", "..", "aspm-report-2026-Q3-en/../../x", "aspm-report-2026-Q3-en.pdf",
                                    "/etc/passwd", "aspm-report-", "ASPM-REPORT-2026-Q3-EN", "aspm-report-2026-Q3-en\x00",
                                    "aspm-report-" + "a" * 60 + "-en", "", "aspm-report-2026-Q3-en ", "aspm-report-%2e%2e-en"])
def test_hostile_ids_find_nothing_even_if_a_file_exists(tmp_path, bad_id):
    touch(tmp_path, "aspm-report-2026-Q3-en.pdf")
    assert find(tmp_path, bad_id) is None


def test_the_found_path_comes_from_the_listing(tmp_path):
    p = touch(tmp_path, "aspm-report-2026-Q3-en.pdf")
    found = find(tmp_path, "aspm-report-2026-Q3-en")
    assert found.path == p and found.path.parent == tmp_path and found.ext == "pdf"
    assert find(tmp_path, "aspm-report-2026-Q2-en") is None


def test_non_string_ids_are_refused(tmp_path):
    assert find(tmp_path, None) is None and find(tmp_path, 123) is None


# ------------------------------------------------------------------ samples
def test_sample_flag_lasts_only_while_the_file_is_unchanged(tmp_path):
    touch(tmp_path, "aspm-report-2026-Q3-en.pdf", mtime=1_760_000_000)
    touch(tmp_path, "aspm-report-2026-Q3-fr.pdf", mtime=1_760_000_000)
    mark_sample(tmp_path, ["aspm-report-2026-Q3-en.pdf"])
    flags = {i.id: i.meta["sample"] for i in scan(tmp_path)}
    assert flags == {"aspm-report-2026-Q3-en": True, "aspm-report-2026-Q3-fr": False}
    touch(tmp_path, "aspm-report-2026-Q3-en.pdf", b"a real report now", mtime=1_770_000_000)      # regenerated for real
    assert {i.id: i.meta["sample"] for i in scan(tmp_path)}["aspm-report-2026-Q3-en"] is False


def test_sample_index_drops_vanished_files_and_survives_garbage(tmp_path):
    touch(tmp_path, "aspm-report-2026-Q3-en.pdf"); touch(tmp_path, "aspm-report-2026-Q2-en.pdf")
    mark_sample(tmp_path, ["aspm-report-2026-Q3-en.pdf", "aspm-report-2026-Q2-en.pdf"])
    (tmp_path / "aspm-report-2026-Q2-en.pdf").unlink()
    touch(tmp_path, "aspm-report-2026-Q1-en.pdf")
    mark_sample(tmp_path, ["aspm-report-2026-Q1-en.pdf"])
    assert set(read_sample_index(tmp_path)) == {"aspm-report-2026-Q3-en.pdf", "aspm-report-2026-Q1-en.pdf"}
    (tmp_path / files.SAMPLE_INDEX).write_text("{not json")
    assert read_sample_index(tmp_path) == {} and len(scan(tmp_path)) == 2
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]       # the atomic write left nothing behind


def test_the_sample_index_itself_is_never_listed_or_downloadable(tmp_path):
    touch(tmp_path, "aspm-report-2026-Q3-en.pdf")
    mark_sample(tmp_path, ["aspm-report-2026-Q3-en.pdf"])
    assert [i.id for i in scan(tmp_path)] == ["aspm-report-2026-Q3-en"]
    assert find(tmp_path, ".sample-index") is None


def test_stems_present_detects_a_collision_in_either_format(tmp_path):
    touch(tmp_path, "aspm-report-2026-Q3-en.pdf")
    assert stems_present(tmp_path, ["aspm-report-2026-Q3-en.html", "aspm-report-2026-Q3-fr.html"]) == ["aspm-report-2026-Q3-en"]
    assert stems_present(tmp_path, ["aspm-report-2026-Q2-en.pdf"]) == []
    assert stems_present(tmp_path / "missing", ["aspm-report-2026-Q3-en.pdf"]) == []
