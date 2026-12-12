"""FastAPI dependencies shared by the routes."""
from __future__ import annotations

from fastapi import Request

from .pagination import PageParams, validate_page_params


def page_params(page: int = 1, page_size: int = 25) -> PageParams:
    """?page and ?page_size, validated (CONTRACTS-001 section 1). `sort` is read by each route, which knows its fields."""
    return validate_page_params(page, page_size)


def get_reader(request: Request):
    return request.app.state.reader
