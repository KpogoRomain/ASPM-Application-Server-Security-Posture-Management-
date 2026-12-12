"""Load and validate tools/*.yml manifests."""
from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from .config import parse_duration
from .models import Manifest


def load_manifests(tools_dir: Path) -> tuple[dict[str, Manifest], dict[str, str]]:
    """Return (manifests by name, errors by filename). Never raises per file."""
    manifests: dict[str, Manifest] = {}
    errors: dict[str, str] = {}
    if not Path(tools_dir).is_dir():
        return manifests, {str(tools_dir): "tools directory not found"}
    for f in sorted(Path(tools_dir).glob("*.yml")):
        try:
            data = yaml.safe_load(f.read_text())
            m = Manifest(**data)
            if m.name != f.stem:
                raise ValueError(f"name {m.name!r} does not match file name {f.stem!r}")
            if m.cadence:
                parse_duration(m.cadence)          # ValueError -> reported for this file only
            manifests[m.name] = m
        except ValidationError as e:
            errors[f.name] = "; ".join(
                f"{'.'.join(str(x) for x in err['loc'])}: {err['msg']}" for err in e.errors())
        except Exception as e:  # yaml errors, value errors
            errors[f.name] = str(e)
    return manifests, errors
