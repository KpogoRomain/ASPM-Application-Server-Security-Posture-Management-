"""Concurrent SSE streams per user (CONTRACTS 1.2.3: at most 5; the sixth gets 429 RATE_LIMITED + Retry-After).

In-process and thread-safe. Each slot carries a lease that expires on its own, so a stream that dies without
running its cleanup (crash, cancelled before the first read) can never hold a slot forever.
NOTE: the counter lives in one API process; with several worker processes the effective limit is per worker.
"""
from __future__ import annotations

import os
import threading
import time
from typing import Callable, Optional

DEFAULT_LIMIT = 5
RETRY_AFTER_SECONDS = 5


def limit_from_env(default: int = DEFAULT_LIMIT) -> int:
    try:
        v = int(os.environ.get("ASPM_API_SSE_MAX_PER_USER", default))
    except ValueError:
        return default
    return min(max(v, 1), 100)


class StreamLimiter:
    def __init__(self, limit: int = DEFAULT_LIMIT, clock: Callable[[], float] = time.monotonic):
        self.limit, self._clock = limit, clock
        self._lock = threading.Lock()
        self._slots: dict[str, dict[int, float]] = {}
        self._next = 0

    def acquire(self, user_id: str, lease_seconds: float) -> Optional[Callable[[], None]]:
        """A release function (safe to call many times), or None when the user is at the limit."""
        now = self._clock()
        with self._lock:
            slots = self._slots.setdefault(user_id, {})
            for k in [k for k, expires in slots.items() if expires <= now]:      # leases that ran out
                del slots[k]
            if len(slots) >= self.limit:
                return None
            self._next += 1
            token = self._next
            slots[token] = now + lease_seconds

        def release() -> None:
            with self._lock:
                held = self._slots.get(user_id)
                if held is not None:
                    held.pop(token, None)
                    if not held:
                        self._slots.pop(user_id, None)
        return release

    def active(self, user_id: str) -> int:
        now = self._clock()
        with self._lock:
            return sum(1 for e in self._slots.get(user_id, {}).values() if e > now)
