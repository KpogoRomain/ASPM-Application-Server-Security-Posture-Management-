"""Command registry routes (CONTRACTS-001 section 9). GET needs commands.read; executing also needs the entry's own
permission (the stricter of the two decides); a run is readable by whoever started it or holds the entry's permission."""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Request

from ..envelope import Envelope, envelope
from ..errors import ApiError
from ..schemas.commands import CommandDefinition, CommandExecuteRequest, CommandRun


def user_id(user) -> str:
    uid = user.get("id") if isinstance(user, dict) else getattr(user, "id", None)
    if not uid:
        raise ApiError("INTERNAL_ERROR", "The authenticated user has no id")
    return str(uid)


def user_permissions(user) -> frozenset:
    perms = user.get("permissions") if isinstance(user, dict) else getattr(user, "permissions", ())
    return frozenset(perms or ())


def build_router(permission, interfaces, service) -> APIRouter:
    router = APIRouter(tags=["commands"])
    read = [Depends(permission("commands.read"))]
    who = Depends(interfaces.current_user)

    # `values` exists only for enums and is not nullable in the contract: unset fields are left out of the body
    @router.get("/commands", response_model=Envelope[list[CommandDefinition]], dependencies=read,
                response_model_exclude_unset=True)
    def list_commands(request: Request):
        return envelope(request, service.definitions())

    @router.get("/commands/runs/{run_id}", response_model=Envelope[CommandRun], dependencies=read)
    def get_run(run_id: str, request: Request, user=who):
        row = service.run_row(run_id)
        if row is None:
            raise ApiError("NOT_FOUND", "Command run not found")
        spec = service.spec(row["command_id"])
        own = row["user_id"] == user_id(user)
        if not own and (spec is None or spec.permission not in user_permissions(user)):
            # The output of a command is as sensitive as running it: same permission, or your own run.
            interfaces.audit_record("authz.check", "permission", spec.permission if spec else row["command_id"],
                                    "denied", {"reason": "missing_permission", "route": "commands.runs.get"})
            raise ApiError("FORBIDDEN", "You do not have permission to do this.", details=[{"reason": "missing_permission"}])
        return envelope(request, service.get_run(run_id))

    @router.get("/commands/{id}", response_model=Envelope[CommandDefinition], dependencies=read,
                response_model_exclude_unset=True)
    def get_command(id: str, request: Request):
        definition = service.definition(id)
        if definition is None:
            raise ApiError("NOT_FOUND", "Command not found")
        return envelope(request, definition)

    @router.post("/commands/{id}/execute", response_model=Envelope[CommandRun], status_code=202, dependencies=read)
    def execute(id: str, request: Request, body: Optional[CommandExecuteRequest] = None, user=who):
        run = service.execute(id, body.parameters if body else None, user_id=user_id(user),
                              user_permissions=user_permissions(user),
                              request_id=getattr(request.state, "request_id", None),
                              audit=interfaces.audit_record)
        return envelope(request, run)

    return router
