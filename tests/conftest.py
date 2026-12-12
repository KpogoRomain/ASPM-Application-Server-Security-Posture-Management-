from pathlib import Path

import pytest

from aspm.config import load_settings
from aspm.manifests import load_manifests

ROOT = Path(__file__).resolve().parents[1]
TEST_CONFIG = ROOT / "tests" / "aspm.test.yml"      # never the owner's config/aspm.yml

SECRET_ENV = ("DOJO_TOKEN", "DT_TOKEN", "WPSCAN_API_TOKEN", "GITHUB_TOKEN", "SMTP_USER",
              "SMTP_PASSWORD", "TRIVY_USERNAME", "TRIVY_PASSWORD", "ZAP_AUTH_USER", "ZAP_AUTH_PASS",
              "ASPM_CONFIG")


@pytest.fixture(autouse=True)
def _isolated_environment(monkeypatch):
    """Tokens exported in the developer's shell must not change test results."""
    for name in SECRET_ENV:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(scope="session")
def settings():
    return load_settings(TEST_CONFIG).model_copy(update={"root": ROOT})


@pytest.fixture(scope="session")
def manifests(settings):
    m, errors = load_manifests(ROOT / "tools-available")
    assert not errors, errors
    return m


PTYPES = {7: "Applications", 8: "Infrastructure"}


def product(pid, name, tags, desc="", crit="high", ptype=7):
    return {"id": pid, "name": name, "tags": tags, "description": desc,
            "business_criticality": crit, "prod_type": ptype}
