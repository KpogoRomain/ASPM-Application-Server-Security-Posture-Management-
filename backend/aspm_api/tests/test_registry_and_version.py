"""Discovery of WP4's services and the contract version read from the changelog (pure, no web framework)."""
from types import SimpleNamespace

import pytest

from aspm_api.contracts import read_contract_version
from aspm_api.services import registry
from aspm_api.services.registry import Services, discover


def test_contract_version_is_read_from_the_newest_heading(tmp_path):
    (tmp_path / "CHANGELOG.md").write_text("# log\n\nrules\n\n## 1.2.1 (minor) - x\n- a\n\n## 1.2.0 - y\n## 1.0.0\n")
    assert read_contract_version(tmp_path) == "1.2.1"


def test_contract_version_missing_or_headless_is_none(tmp_path):
    assert read_contract_version(tmp_path) is None
    (tmp_path / "CHANGELOG.md").write_text("no headings here")
    assert read_contract_version(tmp_path) is None


def test_no_wp4_module_means_nothing_is_mounted(monkeypatch):
    def missing(name):
        raise ModuleNotFoundError("No module named 'aspm_api.adapters'", name="aspm_api.adapters")
    monkeypatch.setattr("aspm_api.services.registry.importlib", SimpleNamespace(import_module=missing))
    assert discover(None) == Services()


def test_get_services_attributes_are_picked_up_and_missing_ones_are_none(monkeypatch):
    findings, health = object(), object()
    mod = SimpleNamespace(get_services=lambda settings: SimpleNamespace(findings=findings, health=health, other=1))
    monkeypatch.setattr("aspm_api.services.registry.importlib", SimpleNamespace(import_module=lambda n: mod))
    got = discover("settings")
    assert got.findings is findings and got.health is health
    assert got.dependencies is None and got.monitoring is None and got.asset_write is None


def test_module_without_get_services_is_treated_as_not_delivered(monkeypatch):
    monkeypatch.setattr("aspm_api.services.registry.importlib", SimpleNamespace(import_module=lambda n: SimpleNamespace()))
    assert discover(None) == Services()


def test_a_broken_wp4_package_is_not_hidden(monkeypatch):
    def broken(name):
        raise ModuleNotFoundError("No module named 'requests'", name="requests")
    monkeypatch.setattr("aspm_api.services.registry.importlib", SimpleNamespace(import_module=broken))
    with pytest.raises(ModuleNotFoundError):
        discover(None)
