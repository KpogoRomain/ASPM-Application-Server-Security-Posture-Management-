"""Step A: deploy/api/entrypoint.sh refuses unsafe configuration and names only the problem, never the value."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from conftest import ROOT

SCRIPT = ROOT / "deploy" / "api" / "entrypoint.sh"
SECRET_KEY = "k" * 40 + "SECRETKEYVALUE"
TOTP = "T" * 43 + "="
DB_PW = "dbpasswordVALUE0123456789"
TOKEN = "dojo-read-token-VALUE"


@pytest.fixture()
def box(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shim = bin_dir / "uvicorn"
    shim.write_text('#!/bin/sh\necho "uvicorn $*" > "$SHIM_OUT"\n')
    shim.chmod(0o755)
    data = tmp_path / "data"
    data.mkdir()
    (data / "state.db").write_text("")
    cfg = tmp_path / "aspm.yml"
    cfg.write_text("x: 1\n")
    env = {
        "PATH": f"{bin_dir}:/usr/bin:/bin",
        "SHIM_OUT": str(tmp_path / "shim.out"),
        "ASPM_IDENTITY_DB_URL": f"postgresql+psycopg://aspm_app:{DB_PW}@identity-db:5432/aspm_identity",
        "ASPM_SECRET_KEY": SECRET_KEY,
        "ASPM_TOTP_ENCRYPTION_KEYS": TOTP,
        "DOJO_TOKEN": TOKEN,
        "ASPM_DATA_DIR": str(data),
        "ASPM_CONFIG": str(cfg),
    }
    return env, tmp_path


def run(env, *args):
    return subprocess.run(["sh", str(SCRIPT), *args], env=env, capture_output=True, text=True)


def test_valid_configuration_starts_uvicorn_with_one_worker_and_proxy_headers(box):
    env, tmp = box
    r = run(env)
    assert r.returncode == 0, r.stderr
    out = (tmp / "shim.out").read_text()
    assert "aspm_api.app:get_asgi_app --factory" in out and "--workers 1" in out and "--port 8000" in out
    # uvicorn must NOT rewrite the peer address itself: the API's own trusted-proxy check does that (ASPM_TRUSTED_PROXIES)
    assert "--no-proxy-headers" in out and "--forwarded-allow-ips" not in out


def test_other_commands_pass_through(box):
    env, _ = box
    r = run(env, "echo", "hello")
    assert r.returncode == 0 and r.stdout.strip() == "hello"


@pytest.mark.parametrize("name,change,message", [
    ("ASPM_IDENTITY_DB_URL", None, "ASPM_IDENTITY_DB_URL is empty"),
    ("ASPM_SECRET_KEY", None, "ASPM_SECRET_KEY is empty"),
    ("ASPM_SECRET_KEY", "short", "at least 32"),
    ("ASPM_TOTP_ENCRYPTION_KEYS", None, "ASPM_TOTP_ENCRYPTION_KEYS is empty"),
    ("ASPM_IDENTITY_DB_URL", "postgresql+psycopg://aspm_owner:ownerpw@identity-db:5432/aspm_identity", "role aspm_app"),
    ("ASPM_IDENTITY_DB_URL", "postgresql+psycopg://aspm_admin:adminpw@identity-db:5432/aspm_identity", "role aspm_app"),
    ("ASPM_IDENTITY_DB_URL", "postgresql://postgres@identity-db/db", "role aspm_app"),
    ("ASPM_IDENTITY_DB_URL", "sqlite:////tmp/identity.db", "SQLite"),
    ("ASPM_DATA_DIR", None, "ASPM_DATA_DIR is empty"),
    ("ASPM_DATA_DIR", "/definitely/not/here", "SAME absolute path"),
    ("ASPM_CONFIG", "/definitely/not/here.yml", "config file not found"),
])
def test_refuses_unsafe_configuration_without_leaking_values(box, name, change, message):
    env, _ = box
    if change is None:
        env.pop(name)
    else:
        env[name] = change
    r = run(env)
    assert r.returncode == 78 and message in r.stderr, r.stderr
    leaked = [v for v in (SECRET_KEY, TOTP, DB_PW, TOKEN, "ownerpw", "adminpw") if v in r.stdout + r.stderr]
    assert not leaked
    assert not (Path(env["SHIM_OUT"])).exists(), "the server must not start"


def test_refuses_when_write_token_equals_read_token(box):
    env, _ = box
    env["ASPM_DOJO_WRITE_TOKEN"] = TOKEN
    r = run(env)
    assert r.returncode == 78 and "identical" in r.stderr and TOKEN not in r.stderr


def test_accepts_distinct_write_token(box):
    env, _ = box
    env["ASPM_DOJO_WRITE_TOKEN"] = "another-maintainer-token"
    assert run(env).returncode == 0


def open_path_for_others(tmp):
    """pytest's temporary folders are private to the running user; let another user walk down to this test's files."""
    for d in [tmp, *tmp.parents]:
        if str(d) in ("/", "/tmp", "/var/tmp"):
            break
        os.chmod(d, os.stat(d).st_mode | 0o001)


def as_user(env, uid, *args):
    """Run the entrypoint as an unprivileged user with no capabilities and no supplementary groups (the systemd unit's situation)."""
    cmd = ["setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups", "--inh-caps=-all", "--bounding-set=-all", "sh", str(SCRIPT), *args]
    return subprocess.run(cmd, env=env, capture_output=True, text=True)


@pytest.mark.skipif(os.geteuid() != 0 or not shutil.which("setpriv"), reason="needs root and setpriv to switch user")
def test_runs_as_an_unprivileged_user_without_capabilities_when_the_data_folder_is_theirs(box):
    """Recommended systemd mode: same user as the daemon, no root, no capabilities."""
    env, tmp = box
    uid = 65534
    open_path_for_others(tmp)
    for p in (tmp, tmp / "bin", tmp / "data", tmp / "data" / "state.db", tmp / "aspm.yml", tmp / "bin" / "uvicorn"):
        os.chmod(p, 0o755 if p.is_dir() or p.name == "uvicorn" else 0o644)
    shutil.chown(tmp / "data", uid, uid)
    shutil.chown(tmp / "data" / "state.db", uid, uid)
    env["SHIM_OUT"] = str(tmp / "data" / "shim.out")          # the only place that user may write
    r = as_user(env, uid)
    assert r.returncode == 0, r.stderr
    assert "get_asgi_app" in (tmp / "data" / "shim.out").read_text()


@pytest.mark.skipif(os.geteuid() != 0 or not shutil.which("setpriv"), reason="needs root and setpriv to switch user")
def test_unprivileged_user_is_refused_when_the_data_folder_belongs_to_someone_else(box):
    """The Compose-mode problem, reproduced: a non-root API cannot use a root-owned data folder, and says so plainly."""
    env, tmp = box
    open_path_for_others(tmp)
    for p in (tmp, tmp / "bin", tmp / "data", tmp / "data" / "state.db", tmp / "aspm.yml", tmp / "bin" / "uvicorn"):
        os.chmod(p, 0o755 if p.is_dir() or p.name == "uvicorn" else 0o644)
    r = as_user(env, 65534)             # folder still owned by root, mode 755
    assert r.returncode == 78 and "not writable" in r.stderr


def test_missing_state_db_only_warns(box):
    env, tmp = box
    (Path(env["ASPM_DATA_DIR"]) / "state.db").unlink()
    r = run(env)
    assert r.returncode == 0 and "state.db does not exist yet" in r.stderr
