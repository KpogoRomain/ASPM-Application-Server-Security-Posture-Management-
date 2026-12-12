"""Server-Sent Events for one scan: snapshot (replay after Last-Event-ID), then live events.

* Source of truth is run_events in state.db (written by the orchestrator); polling it every `poll_seconds`.
* Heartbeat comments keep proxies from closing an idle stream.
* The stream ends after a terminal event, when the scan is finished and drained, when the client
  disconnects, or after `max_seconds` (the client reconnects with Last-Event-ID and is authenticated again).
* No progress is invented. A scan with no stored events produces no events.
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
from dataclasses import dataclass
from typing import AsyncIterator, Callable, Optional

from fastapi.concurrency import run_in_threadpool
from starlette.requests import Request

from .errors import ScanApiError
from .events import TERMINAL_EVENTS, sse_comment, sse_frame

log = logging.getLogger(__name__)


def _env_float(name: str, default: float, lo: float, hi: float) -> float:
    try:
        v = float(os.environ.get(name, default))
    except ValueError:
        return default
    return min(max(v, lo), hi)


@dataclass(frozen=True)
class StreamSettings:
    poll_seconds: float = 1.0
    heartbeat_seconds: float = 15.0
    max_seconds: float = 900.0
    retry_ms: int = 3000

    @classmethod
    def from_env(cls) -> "StreamSettings":
        return cls(poll_seconds=_env_float("ASPM_API_SSE_POLL_SECONDS", 1.0, 0.2, 30.0),
                   heartbeat_seconds=_env_float("ASPM_API_SSE_HEARTBEAT_SECONDS", 15.0, 1.0, 120.0),
                   max_seconds=_env_float("ASPM_API_SSE_MAX_SECONDS", 900.0, 5.0, 86400.0))


def parse_last_event_id(raw: Optional[str]) -> int:
    """The Last-Event-ID header: an integer sequence. Absent or empty means from the start."""
    if raw is None or raw.strip() == "":
        return 0
    try:
        v = int(raw.strip())
    except ValueError:
        v = -1
    if v < 0 or v > 2**53:
        raise ScanApiError("VALIDATION_ERROR", "invalid Last-Event-ID",
                           [{"field": "Last-Event-ID", "reason": "must be a non-negative integer"}])
    return v


async def event_stream(request: Request, fetch: Callable[[int], tuple[list[dict], bool]], after: int,
                       settings: StreamSettings,
                       sleep: Callable[[float], "asyncio.Future"] = asyncio.sleep) -> AsyncIterator[str]:
    """fetch(after_seq) -> (wire events after that sequence, scan_is_finished). Runs in a worker thread."""
    started = last_sent = time.monotonic()
    yield f"retry: {settings.retry_ms}\n\n"
    drained_after_finish = False
    try:
        while True:
            events, finished = await run_in_threadpool(fetch, after)
            for ev in events:
                after = ev["sequence"]
                yield sse_frame(ev)
                last_sent = time.monotonic()
                if ev["event_type"] in TERMINAL_EVENTS:
                    return
            if events:
                continue                                 # more may be waiting: read again without sleeping
            if finished:
                if drained_after_finish:
                    yield sse_comment("stream complete")
                    return
                drained_after_finish = True              # one more read: the terminal event may be just behind
                await sleep(min(settings.poll_seconds, 0.3))
                continue
            now = time.monotonic()
            if now - started >= settings.max_seconds:
                yield sse_comment("max stream time reached, reconnect with Last-Event-ID")
                return
            if now - last_sent >= settings.heartbeat_seconds:
                yield sse_comment("heartbeat")
                last_sent = now
            if await request.is_disconnected():
                return
            await sleep(settings.poll_seconds)
    except (asyncio.CancelledError, GeneratorExit):
        raise                                            # the server is closing the connection: nothing to clean
    except ScanApiError as e:                            # e.g. the database became unavailable mid-stream
        log.warning("event stream ended: %s", e.code)
        yield sse_comment("stream error, reconnect with Last-Event-ID")
