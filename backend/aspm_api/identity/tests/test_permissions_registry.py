import json
import re

import pytest

from aspm_api.security import permissions as P
from aspm_api.security._contracts import ContractError, contracts_dir, load_json


def test_registry_matches_the_frozen_file():
    raw = load_json("permissions.json")
    assert P.REGISTRY.version == raw["version"]                 # whatever label the contract carries now
    assert re.fullmatch(r"\d+\.\d+\.\d+", P.REGISTRY.version)
    assert set(P.REGISTRY.permissions) == {p["id"] for p in raw["permissions"]}
    assert P.REGISTRY.reserved == {"scans.cancel", "findings.triage", "reports.send"}
    assert "scans.launch" in P.REGISTRY.active and "scans.cancel" not in P.REGISTRY.active


def test_default_roles_expand_as_in_contracts_001_section_3():
    roles = P.REGISTRY.default_roles
    assert roles["viewer"] == {"dashboard.read", "assets.read", "findings.read", "dependencies.read",
                               "scans.read", "schedules.read", "monitoring.read", "reports.read"}
    assert roles["operator"] == roles["viewer"] | {"scans.launch", "reports.generate", "reports.download", "commands.read"}
    assert roles["analyst"] == roles["operator"]
    assert roles["administrator"] == P.REGISTRY.active
    # nobody gets a reserved permission by default; analyst cannot touch integrations
    assert not (P.REGISTRY.reserved & roles["administrator"])
    assert "integrations.manage" not in roles["analyst"] and "settings.manage" not in roles["operator"]


def test_require_registered_rejects_typos():
    assert P.require_registered("scans.read") == "scans.read"
    with pytest.raises(ValueError):
        P.require_registered("scans.reed")


def _base():
    return {"version": "1.0.0", "permissions": [{"id": "a.read", "status": "active"}], "default_roles": {"r": ["a.read"]}}


@pytest.mark.parametrize("mutate,fragment", [
    (lambda d: d.update(version="x"), "version"),
    (lambda d: d.update(permissions=[]), "permissions"),
    (lambda d: d["permissions"].append({"id": "a.read", "status": "active"}), "duplicate"),
    (lambda d: d["permissions"].append({"id": "BAD ID", "status": "active"}), "bad permission id"),
    (lambda d: d["permissions"].append({"id": "b.read", "status": "weird"}), "status"),
    (lambda d: d["default_roles"].update(r=["nope.read"]), "unknown permission"),
    (lambda d: d["default_roles"].update(r=["@ghost"]), "unknown role"),
    (lambda d: d["default_roles"].update(r=["@s"], s=["@r"]), "cycle"),
])
def test_malformed_registry_is_refused(mutate, fragment):
    d = _base()
    mutate(d)
    with pytest.raises(P.PermissionRegistryError, match=fragment):
        P.parse_registry(d)


def test_missing_contract_file_fails_loudly(tmp_path):
    with pytest.raises(ContractError, match="not found"):
        P.load_registry(tmp_path)


def test_bad_json_fails_loudly(tmp_path):
    (tmp_path / "permissions.json").write_text("{nope")
    with pytest.raises(ContractError, match="not valid JSON"):
        P.load_registry(tmp_path)


def test_contracts_dir_override(monkeypatch, tmp_path):
    monkeypatch.setenv("ASPM_CONTRACTS_DIR", str(tmp_path))
    assert contracts_dir() == tmp_path
