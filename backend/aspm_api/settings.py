"""API settings. Environment only; the orchestrator's own config/aspm.yml is loaded read-only.

  ASPM_CONFIG                path of config/aspm.yml (same rule as the CLI: aspm.config.default_config_path)
  ASPM_API_CONTRACTS_DIR     folder with errors.json and permissions.json (default: <project>/contracts)
  ASPM_API_LOG_LEVEL         default INFO

No secret is read here. Credentials for Dojo, Dependency-Track and Wazuh are read by WP4's adapters.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .contracts import default_contracts_dir


class ConfigError(RuntimeError):
    """The API cannot start with this configuration. The message is safe to print."""


@dataclass(frozen=True)
class ApiSettings:
    orchestrator_config: Path
    contracts_dir: Path
    log_level: str = "INFO"

    @classmethod
    def from_env(cls, env: Optional[dict] = None) -> "ApiSettings":
        e = os.environ if env is None else env
        if e.get("ASPM_CONFIG"):
            cfg = Path(e["ASPM_CONFIG"])
        else:
            from aspm.config import default_config_path       # same lookup as the CLI
            cfg = default_config_path()
        return cls(orchestrator_config=cfg,
                   contracts_dir=Path(e["ASPM_API_CONTRACTS_DIR"]) if e.get("ASPM_API_CONTRACTS_DIR")
                   else default_contracts_dir(),
                   log_level=(e.get("ASPM_API_LOG_LEVEL") or "INFO").upper())


def load_orchestrator_settings(settings: ApiSettings):
    """aspm.models.Settings, read-only. Raises ConfigError instead of a stack trace."""
    from aspm.config import load_settings
    try:
        return load_settings(settings.orchestrator_config)
    except FileNotFoundError as e:
        raise ConfigError(str(e)) from None
    except Exception as e:
        raise ConfigError(f"orchestrator config is invalid: {type(e).__name__}") from None
