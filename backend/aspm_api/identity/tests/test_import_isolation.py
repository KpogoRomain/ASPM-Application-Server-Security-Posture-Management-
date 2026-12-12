"""Every module of identity/ and security/ must import on its own in a fresh interpreter (Alembic's env,
a bootstrap CLI or WP6 tooling may import any of them first). One subprocess per module."""
import subprocess
import sys
from pathlib import Path

import pytest

PKG = Path(__file__).resolve().parents[2]          # backend/aspm_api
BACKEND = PKG.parent


def _modules():
    out = []
    for sub in ("identity", "security"):
        for f in sorted((PKG / sub).glob("*.py")):
            out.append(f"aspm_api.{sub}" if f.name == "__init__.py" else f"aspm_api.{sub}.{f.stem}")
    return out


@pytest.mark.parametrize("module", _modules())
def test_module_imports_first_in_a_fresh_interpreter(module):
    r = subprocess.run([sys.executable, "-c", f"import {module}"], cwd=BACKEND, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, f"import {module} failed:\n{r.stderr[-1500:]}"


def test_there_are_modules_to_check():
    assert len(_modules()) >= 20


def test_lazy_names_resolve_in_a_fresh_interpreter():
    code = ("import aspm_api.identity as i\n"
            "from aspm_api.identity import record_scan_link, router, init_identity, shutdown_identity\n"
            "from fastapi import APIRouter\n"
            "assert isinstance(i.router, APIRouter) and callable(record_scan_link)\n"
            "import aspm_api.identity.api\n"
            "assert isinstance(i.router, APIRouter)\n")
    r = subprocess.run([sys.executable, "-c", code], cwd=BACKEND, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-1500:]
