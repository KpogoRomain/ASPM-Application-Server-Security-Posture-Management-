"""Locate the frozen contract files (contracts/permissions.json, contracts/errors.json).

The contracts directory is <project root>/contracts. Set ASPM_API_CONTRACTS_DIR (the variable WP1 uses; ASPM_CONTRACTS_DIR also works) to override it
(for example in a container image that ships the files elsewhere).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


class ContractError(RuntimeError):
    """A contract file is missing or malformed. Raised at import time, on purpose."""


def contracts_dir() -> Path:
    env = os.environ.get("ASPM_API_CONTRACTS_DIR") or os.environ.get("ASPM_CONTRACTS_DIR")
    if env:
        return Path(env)
    # <root>/backend/aspm_api/security/_contracts.py -> parents[3] == <root>
    return Path(__file__).resolve().parents[3] / "contracts"


def load_json(name: str, directory: Path | None = None) -> Any:
    path = (directory or contracts_dir()) / name
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError as exc:
        raise ContractError(f"contract file not found: {path} "
                            f"(copy contracts/{name} or set ASPM_CONTRACTS_DIR)") from exc
    except json.JSONDecodeError as exc:
        raise ContractError(f"contract file is not valid JSON: {path}: {exc}") from exc
