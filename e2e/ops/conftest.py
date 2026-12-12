"""Shared fixtures for the deployment checks (WP6). Run from the project root:  python -m pytest e2e/ops -q
They never touch the owner's real .env, secrets or data: every test works in a temporary copy of the project files."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(os.environ.get("ASPM_PROJECT_ROOT", Path(__file__).resolve().parents[2])).resolve()

COPY_ITEMS = ["docker-compose.yml", "versions.env", "compose", "deploy", "docs/ops", "contracts"]


def have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def compose_available() -> bool:
    try:
        return subprocess.run(["docker", "compose", "version"], capture_output=True).returncode == 0
    except OSError:
        return False


@pytest.fixture()
def project(tmp_path):
    """A throw-away project folder: the deployment files of ROOT plus a fake .env and the folders compose expects."""
    dest = tmp_path / "proj"
    dest.mkdir()
    for item in COPY_ITEMS:
        src = ROOT / item
        if not src.exists():
            continue
        tgt = dest / item
        tgt.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, tgt, ignore=shutil.ignore_patterns("web-secrets", "__pycache__"))
        else:
            shutil.copy2(src, tgt)
    (dest / "deploy" / "web-secrets").mkdir(parents=True, exist_ok=True)
    data = tmp_path / "data"
    data.mkdir()
    for d in ("config", "tools", "templates", "contracts", "backend"):
        (dest / d).mkdir(exist_ok=True)
    (dest / "config" / "aspm.yml").write_text("# test\n")
    (dest / ".env").write_text(
        "COMPOSE_PROJECT_NAME='aspm'\n"
        "COMPOSE_FILE='docker-compose.yml'\n"
        f"ASPM_DATA_DIR='{data}'\n"
        "ASPM_VERSION='1.0.0'\nPYTHON_IMAGE='python:3.12-slim'\nDOCKER_CLI_IMAGE='docker:28-cli'\n"
        "DOJO_TOKEN='orchestrator-dojo-token-value'\nDT_TOKEN='orchestrator-dt-token-value'\n"
        "WAZUH_INDEXER_URL='https://wazuh.example:9200'\nWAZUH_USER='reader'\nWAZUH_PASS='pw-from-env'\n"
        "DT_POSTGRES_IMAGE='postgres:16-alpine'\n"
    )
    return dest


def run_web(project: Path, *args, env=None, check=True):
    e = {k: v for k, v in os.environ.items() if k != "ASPM_WEB_MODE"}
    e.update(env or {})
    return subprocess.run([str(project / "deploy" / "bin" / "aspm-web"), *args], cwd=project, capture_output=True, text=True, env=e, check=check)


@pytest.fixture()
def initialised(project):
    run_web(project, "init")
    return project


def compose_config(project: Path, mode="compose", extra_files=()) -> dict:
    files = ["docker-compose.yml", "compose/postgres.yml", "compose/api.yml", "compose/proxy.yml", *extra_files]
    env = {**os.environ, "COMPOSE_FILE": ":".join(files), "COMPOSE_PROJECT_NAME": "aspm"}
    for k in ("ASPM_API_USER", "ASPM_API_MEM", "ASPM_IDENTITY_DB_MEM", "ASPM_API_PORT", "ASPM_API_BIND"):
        env.pop(k, None)
    r = subprocess.run(["docker", "compose", "config", "--format", "json"], cwd=project, capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)
