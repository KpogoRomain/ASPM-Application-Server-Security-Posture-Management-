"""Adapter runtime configuration. Reuses the orchestrator's settings and secret lookup (aspm.config).

Names (coordinator ruling, CHANGELOG 1.2.1): DOJO_TOKEN, DT_TOKEN, WAZUH_INDEXER_URL, WAZUH_USER, WAZUH_PASS and the
URLs in aspm.yml are the orchestrator's. API-only names: ASPM_DOJO_WRITE_TOKEN (step D), WAZUH_API_URL/USER/PASS
(step C, optional) and the optional ASPM_DOJO_PUBLIC_URL (public base URL used to build `source_url`).
Secrets are read here and live only inside client objects. Nothing in this module is ever logged or serialised.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional
from urllib.parse import urlparse

log = logging.getLogger("aspm_api.adapters")

DEFAULT_HTTP_TIMEOUT = 30          # seconds, per upstream request made for an API call
DEFAULT_INDEX_TTL = 300.0          # seconds the test -> engagement -> product index is trusted
DEFAULT_SUMMARY_TTL = 300.0        # seconds the dashboard findings summary is cached


@dataclass(frozen=True)
class DojoReadConfig:
    url: str
    token: Optional[str] = field(default=None, repr=False)      # repr=False: never printed by accident
    verify_tls: bool = True
    timeout: int = DEFAULT_HTTP_TIMEOUT
    public_url: Optional[str] = None                             # ASPM_DOJO_PUBLIC_URL, validated
    token_env: str = "DOJO_TOKEN"                                # the NAME, shown in health details


def clean_public_url(value: Optional[str]) -> Optional[str]:
    """A public base URL or None. Only http(s) with a host is accepted; the trailing slash is removed."""
    if not value:
        return None
    v = str(value).strip().rstrip("/")
    p = urlparse(v)
    if p.scheme not in ("http", "https") or not p.netloc or p.query or p.fragment:
        log.warning("ASPM_DOJO_PUBLIC_URL is ignored: it must be an http(s) URL")
        return None
    return v


def load_dojo_read_config(settings: Any, secrets: Any, environ: Optional[Mapping[str, str]] = None) -> DojoReadConfig:
    env = os.environ if environ is None else environ
    token_env = getattr(settings.dojo, "token_env", None) or "DOJO_TOKEN"
    return DojoReadConfig(
        url=settings.dojo.url, token=secrets.get(token_env), verify_tls=bool(settings.dojo.verify_tls),
        public_url=clean_public_url(env.get("ASPM_DOJO_PUBLIC_URL")), token_env=token_env)


@dataclass(frozen=True)
class DTReadConfig:
    url: Optional[str]
    key: Optional[str] = field(default=None, repr=False)
    verify_tls: bool = True
    timeout: int = DEFAULT_HTTP_TIMEOUT
    public_url: Optional[str] = None                             # ASPM_DT_PUBLIC_URL, validated
    key_env: str = "DT_TOKEN"

    @property
    def configured(self) -> bool:
        return bool(self.url and self.key)


def load_dt_read_config(settings: Any, secrets: Any, environ: Optional[Mapping[str, str]] = None) -> DTReadConfig:
    env = os.environ if environ is None else environ
    cfg = getattr(settings, "dtrack", None) or {}
    key_env = cfg.get("token_env") or "DT_TOKEN"
    return DTReadConfig(url=cfg.get("url"), key=secrets.get(key_env), verify_tls=bool(cfg.get("verify_tls", True)),
                        public_url=clean_public_url(env.get("ASPM_DT_PUBLIC_URL")), key_env=key_env)


@dataclass(frozen=True)
class WazuhReadConfig:
    """Indexer (vulnerabilities): the orchestrator's WAZUH_INDEXER_URL / WAZUH_USER / WAZUH_PASS.
    Manager API (agents, optional): WAZUH_API_URL / WAZUH_API_USER / WAZUH_API_PASS (API only)."""
    indexer_url: Optional[str] = None
    indexer_user: Optional[str] = field(default=None, repr=False)
    indexer_pass: Optional[str] = field(default=None, repr=False)
    api_url: Optional[str] = None
    api_user: Optional[str] = field(default=None, repr=False)
    api_pass: Optional[str] = field(default=None, repr=False)
    verify: Any = True                       # False, True or a CA file path (the orchestrator's tls_setting)
    index: str = "wazuh-states-vulnerabilities-*"
    timeout: int = DEFAULT_HTTP_TIMEOUT

    @property
    def indexer_configured(self) -> bool:
        return bool(self.indexer_url and self.indexer_user and self.indexer_pass)

    @property
    def api_configured(self) -> bool:
        return bool(self.api_url and self.api_user and self.api_pass)


def load_wazuh_read_config(settings: Any, secrets: Any) -> WazuhReadConfig:
    from aspm.pull import DEFAULT_INDEX, tls_setting
    cfg = getattr(settings, "wazuh", None) or {}
    g = secrets.get
    return WazuhReadConfig(indexer_url=g("WAZUH_INDEXER_URL"), indexer_user=g("WAZUH_USER"), indexer_pass=g("WAZUH_PASS"),
                           api_url=g("WAZUH_API_URL"), api_user=g("WAZUH_API_USER"), api_pass=g("WAZUH_API_PASS"),
                           verify=tls_setting(settings), index=cfg.get("index") or DEFAULT_INDEX)


WRITE_TOKEN_ENV = "ASPM_DOJO_WRITE_TOKEN"        # API only; never DOJO_TOKEN (the read token)


def load_dojo_write_config(settings: Any, secrets: Any) -> DojoReadConfig:
    """Same DefectDojo URL and TLS setting, but the SEPARATE write token. There is no fallback to the read token."""
    return DojoReadConfig(url=settings.dojo.url, token=secrets.get(WRITE_TOKEN_ENV),
                          verify_tls=bool(settings.dojo.verify_tls), token_env=WRITE_TOKEN_ENV)
