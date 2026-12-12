"""Import scan results into DefectDojo (reimport, with import fallback)."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .dojo import DojoClient, DojoError


@dataclass
class ImportResult:
    test_id: int
    mode: str              # "reimport" | "import"
    active_findings: int


def import_scan(client: DojoClient, *, product: str, engagement: str, scan_type: str,
                test_title: str, file_path: Path, close_old: bool = True) -> ImportResult:
    data = {
        "scan_type": scan_type, "product_name": product, "engagement_name": engagement,
        "test_title": test_title, "auto_create_context": "true",
        "active": "true", "verified": "false",
        "close_old_findings": "true" if close_old else "false",
        "close_old_findings_product_scope": "false",
        "deduplication_on_engagement": "true",
    }
    problems = []
    for endpoint, mode in (("/api/v2/reimport-scan/", "reimport"), ("/api/v2/import-scan/", "import")):
        status, body = client.post_file(endpoint, data, file_path)
        if status in (200, 201):
            test_id = body.get("test") if isinstance(body, dict) else None
            if not test_id:
                raise DojoError(f"{mode} succeeded but no test id in response: {str(body)[:200]}")
            return ImportResult(int(test_id), mode, client.active_findings(int(test_id)))
        problems.append(f"{mode}: HTTP {status} {str(body)[:300]}")
        if mode == "reimport" and status in (400, 404):
            continue                      # test may not exist on this Dojo version: try plain import
        break
    raise DojoError("import failed - " + " | ".join(problems))
