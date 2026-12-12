"""Settings + secrets loading, duration parsing."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Optional

import yaml

from .models import Settings

_DUR = re.compile(r"^(\d+)([mhd])$")
_UNIT = {"m": 60, "h": 3600, "d": 86400}


def parse_duration(text: str) -> int:
    """'30m' / '12h' / '3d' -> seconds. Raises ValueError otherwise."""
    m = _DUR.match(str(text).strip())
    if not m:
        raise ValueError(f"invalid duration {text!r} (use e.g. 30m, 12h, 3d)")
    return int(m.group(1)) * _UNIT[m.group(2)]


def default_config_path(package_root: Path | None = None) -> Path:
    """Where config/aspm.yml is looked for, in this order:
    1. $ASPM_CONFIG (explicit);  2. ./config/aspm.yml (current folder);
    3. <project folder>/config/aspm.yml, found from where this package is installed, so
       `aspm` works from ANY folder (an editable install points at the project folder)."""
    env = os.environ.get("ASPM_CONFIG")
    if env:
        return Path(env)
    local = Path("config/aspm.yml")
    if local.exists():
        return local
    root = package_root if package_root is not None else Path(__file__).resolve().parents[1]
    project = root / "config" / "aspm.yml"
    return project if project.exists() else local          # error message names the folder searched


def load_settings(path: Path | str) -> Settings:
    p = Path(path).resolve()
    if not p.exists():
        raise FileNotFoundError(f"config file not found: {p}")
    data = yaml.safe_load(p.read_text()) or {}
    root = p.parent.parent if p.parent.name == "config" else p.parent
    settings = Settings(**data, root=root)
    for tool, every in settings.cadence_defaults.items():
        parse_duration(every)
    return settings


_SENSITIVE_END = ("password", "secret", "api_key", "apikey")


def redacted(obj: Any, key: str = "") -> Any:
    """Copy of a config structure with sensitive values masked."""
    if isinstance(obj, dict):
        return {k: redacted(v, str(k)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redacted(v, key) for v in obj]
    k = key.lower()
    if obj and (k.endswith(_SENSITIVE_END) or k == "token"):
        return "***"
    return obj


class Secrets:
    """Environment variables first, then secrets/credentials.yml."""

    def __init__(self, file: Optional[Path] = None):
        self.file = file
        self._data: dict[str, Any] = {}
        if file and Path(file).exists():
            self._data = yaml.safe_load(Path(file).read_text()) or {}

    def get(self, name: str) -> Optional[str]:
        v = os.environ.get(name)
        if v:
            return v
        v = (self._data.get("secrets") or {}).get(name)
        return str(v) if v else None

    def credential(self, ref: Optional[str]) -> dict[str, Any]:
        if not ref:
            return {}
        return (self._data.get("credentials") or {}).get(ref, {})

    def exists(self) -> bool:
        return bool(self.file and Path(self.file).exists())
