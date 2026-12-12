"""Pure validation helpers shared by the scheduler's asset parser and the asset-management CLI.

No third-party dependency except PyYAML: importable and testable without the rest of ASPM.
Contract: docs/design/ASPM_01 (the ---aspm--- block in a Dojo product's description).
"""
from __future__ import annotations

import ipaddress
import re
import textwrap
from typing import Any, Optional

import yaml

BLOCK_RE = re.compile(r"---aspm---(.*?)---end---", re.S)
KNOWN_KEYS = {"prod_url", "preprod_url", "repo", "repo_ref", "images", "servers",
              "hosts", "wazuh_agent", "credential_ref", "cadence_override", "authorization"}
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
URL_RE = re.compile(r"^https?://[^\s'\"`$\\;|<>]+$")
REPO_RE = re.compile(r"^https://[A-Za-z0-9.-]+/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+(\.git)?/?$")
REF_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
IMAGE_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(:[0-9]+)?(/[A-Za-z0-9._-]+)*"
    r"(:[A-Za-z0-9._-]+)?(@sha256:[a-f0-9]{64})?$")

SAFE_REGEX = re.compile(r"^[^\s'\"`$\\;|&<>]+$")
ZAP_KEYS = {"exclude", "spider_minutes", "scan_minutes", "extra", "timeout_minutes"}
WPSCAN_KEYS = {"throttle_ms": (1, 5000), "max_threads": (1, 20), "request_timeout": (5, 300),
               "timeout_minutes": (1, 720)}
CRIT_WEIGHT = {"very high": 5, "high": 4, "medium": 3, "low": 2, "very low": 1, "none": 1}


# ------------------------------------------------------------- validators
def valid_url(v: str) -> bool:
    return bool(URL_RE.match(v))


def valid_host(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return bool(HOST_RE.match(v))


def valid_image(v: str) -> bool:
    return bool(IMAGE_RE.match(v))


def valid_repo(v: str) -> bool:
    return bool(REPO_RE.match(v))


TARGET_VALIDATORS = {
    "prod_url": valid_url, "preprod_url": valid_url, "images": valid_image,
    "repo": valid_repo, "hosts": valid_host,
}


def parse_block(description: Optional[str]) -> tuple[dict[str, Any], list[str]]:
    """Return (data, errors) from the ---aspm--- block ({} if absent)."""
    if not description:
        return {}, []
    blocks = BLOCK_RE.findall(description.replace("\r\n", "\n"))
    if not blocks:
        if "---aspm---" in description:
            return {}, ["description has ---aspm--- but no closing ---end---"]
        return {}, []
    if len(blocks) > 1:
        return {}, ["description contains more than one ---aspm--- block"]
    try:
        data = yaml.safe_load(textwrap.dedent(blocks[0]))
    except yaml.YAMLError as e:
        return {}, [f"invalid YAML in ---aspm--- block: {str(e).splitlines()[0]}"]
    if data is None:
        return {}, []
    if not isinstance(data, dict):
        return {}, ["---aspm--- block must be a YAML mapping (key: value)"]
    return data, []


def SAFE_RE_OK(x: str) -> bool:
    return bool(SAFE_REGEX.match(x))
