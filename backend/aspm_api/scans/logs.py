"""Reading run.log safely (GET /scans/{id}/logs).

* offset and next_offset are BYTE offsets into run.log; text is the redacted UTF-8 decoding of those bytes.
* A chunk ends at a line end whenever possible, so a secret is never cut in two before redaction, and never
  in the middle of a UTF-8 character.
* While the scan is still running, an unfinished last line is held back until its newline arrives.
* The path comes from the database but is re-checked: it must stay inside <data>/runs and be a regular file.
"""
from __future__ import annotations

import codecs
import logging
import os
import stat
from pathlib import Path
from typing import Callable, Optional

log = logging.getLogger(__name__)

CHUNK_BYTES = 64 * 1024
LINE_LOOKAHEAD = 1024 * 1024


def resolve_log_path(raw_path: Optional[str], runs_dir: Path) -> Optional[Path]:
    """<raw_path>/run.log if it lies inside runs_dir, else None (missing or suspicious value)."""
    if not raw_path:
        return None
    try:
        base = Path(runs_dir).resolve()
        p = (Path(raw_path) / "run.log").resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    if base not in p.parents:
        log.warning("run.log path outside the runs directory was ignored")
        return None
    return p


def read_chunk(path: Path, offset: int, finished: bool, redact: Callable[[str], str],
               chunk_bytes: int = CHUNK_BYTES) -> Optional[dict]:
    """{text, next_offset, complete}, or None when the file does not exist."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as e:
        log.warning("run.log cannot be opened: %s", e.__class__.__name__)
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            return None
        size = st.st_size
        offset = min(offset, size)                       # a client ahead of the file is resynchronised
        f.seek(offset)
        raw = f.read(chunk_bytes)
        end = offset + len(raw)
        if end < size:                                   # more data after this read: cut at a line end
            cut = raw.rfind(b"\n")
            if cut >= 0:
                raw = raw[:cut + 1]
            else:                                        # one very long line: look further for its end
                more = f.read(min(LINE_LOOKAHEAD, size - end))
                nl = more.find(b"\n")
                raw = raw + more[:nl + 1] if nl >= 0 else raw
        elif not finished and raw and not raw.endswith(b"\n"):
            cut = raw.rfind(b"\n")                       # running: hold back the unfinished last line
            if cut >= 0:
                raw = raw[:cut + 1]
            elif len(raw) < chunk_bytes:
                raw = b""
        dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
        text = dec.decode(raw, final=False)
        pending = dec.getstate()[0]                      # an incomplete multi-byte character at the end
        consumed = len(raw) - len(pending)
        if pending and finished and offset + len(raw) >= size:
            text += dec.decode(b"", final=True)
            consumed = len(raw)
        next_offset = offset + consumed
    return {"text": redact(text), "next_offset": next_offset, "complete": bool(finished and next_offset >= size)}
