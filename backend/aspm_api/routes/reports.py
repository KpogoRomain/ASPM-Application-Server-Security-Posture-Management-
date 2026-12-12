"""Executive reports (CONTRACTS-001 8.5): list, metadata, download by id, generate through a command run.

Download is by report id only: the id is matched against the listing of data/reports, never joined into a path.
Generation runs `report generate` without --send and without --out (the registry cannot produce either)."""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse

from ..deps import get_reader, page_params
from ..envelope import Envelope, ListEnvelope, envelope, list_envelope
from ..errors import ApiError
from ..pagination import PageParams, paginate
from ..reports import files
from ..schemas.commands import CommandRun
from ..schemas.reports import ReportFile, ReportGenerateRequest
from .commands import user_id, user_permissions

_MEDIA = {"pdf": "application/pdf", "html": "text/html; charset=utf-8"}


def build_router(permission, interfaces, service) -> APIRouter:
    """`service` is None when the command layer is not available: the three read routes still work."""
    router = APIRouter(tags=["reports"])
    who = Depends(interfaces.current_user)

    @router.get("/reports", response_model=ListEnvelope[ReportFile], dependencies=[Depends(permission("reports.read"))])
    def list_reports(request: Request, paging: PageParams = Depends(page_params), reader=Depends(get_reader)):
        page, total = paginate([r.meta for r in files.scan(reader.reports_dir)], paging)
        return list_envelope(request, page, page=paging.page, page_size=paging.page_size, total=total)

    @router.get("/reports/{id}", response_model=Envelope[ReportFile], dependencies=[Depends(permission("reports.read"))])
    def get_report(id: str, request: Request, reader=Depends(get_reader)):
        found = files.find(reader.reports_dir, id)
        if found is None:
            raise ApiError("NOT_FOUND", "Report not found")
        return envelope(request, found.meta)

    @router.get("/reports/{id}/download", dependencies=[Depends(permission("reports.download"))],
                response_class=FileResponse, responses={200: {"content": {"application/pdf": {}, "text/html": {}}}})
    def download_report(id: str, reader=Depends(get_reader)):
        found = files.find(reader.reports_dir, id)
        if found is None:
            raise ApiError("NOT_FOUND", "Report not found")
        interfaces.audit_record("report.download", "report", found.id, "success", {"format": found.ext})
        headers = {"X-Content-Type-Options": "nosniff"}
        if found.ext == "html":                       # a downloaded report must never run scripts or load anything
            headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
        return FileResponse(found.path, media_type=_MEDIA[found.ext], filename=f"{found.id}.{found.ext}",
                            content_disposition_type="attachment", headers=headers)

    if service is None:
        return router

    @router.post("/reports", response_model=Envelope[CommandRun], status_code=202,
                 dependencies=[Depends(permission("reports.generate"))])
    def generate_report(request: Request, body: Optional[ReportGenerateRequest] = None, user=who):
        params = body.model_dump(exclude_none=True) if body else {}
        run = service.execute("report.generate", params, user_id=user_id(user),
                              user_permissions=user_permissions(user),
                              request_id=getattr(request.state, "request_id", None),
                              audit=interfaces.audit_record, audit_action="report.generate")
        return envelope(request, run)

    return router
