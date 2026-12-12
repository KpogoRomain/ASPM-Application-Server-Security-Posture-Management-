"""meta.sources / meta.partial helper (pure: no web framework needed)."""
from __future__ import annotations

from typing import Any, Optional

from .redaction import redact_text


def sources_meta(statuses: dict[str, Optional[str]]) -> dict[str, Any]:
    """{"sources": {...}, "partial": bool} from {source: None (ok) | error text (unavailable)}.
    Error text is shortened and scrubbed: it is shown to the client."""
    sources = {name: ({"status": "ok"} if err is None
                      else {"status": "unavailable", "error": redact_text(err, 200)})
               for name, err in statuses.items()}
    return {"sources": sources, "partial": any(e is not None for e in statuses.values())}
