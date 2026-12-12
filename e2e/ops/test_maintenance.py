"""Step C: deploy/api/maintenance.sh (flush as the application role, purge as the owner role) and the compose service behind it.
`python` is replaced by a stub that records what it was given. The real module is WP3's and is not in the snapshot yet."""
import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from conftest import ROOT, compose_available, compose_config, have, run_web

SH = ROOT / "deploy/api/maintenance.sh"
APP_URL = "postgresql+psycopg://aspm_app:APPPASSWORD123@127.0.0.1:5433/aspm_identity"
OWNER_PW = "OWNERPASSWORD456"


@pytest.fixture()
def stub(tmp_path):
    out = tmp_path / "seen.json"
    py = tmp_path / "python"
    py.write_text(f"""#!/bin/sh
if [ "$1" = "-c" ]; then [ "$STUB_HAS_MODULE" = 0 ] && exit 1; exit 0; fi
python3 - "$@" <<'PY'
import json, os, sys
json.dump({{"args": sys.argv[1:], "url": os.environ.get("ASPM_IDENTITY_DB_URL"), "owner_pw_present": "ASPM_DB_OWNER_PASSWORD" in os.environ, "api_secrets": [k for k in ("ASPM_SECRET_KEY", "ASPM_TOTP_ENCRYPTION_KEYS", "DOJO_TOKEN", "DT_TOKEN", "ASPM_DOJO_WRITE_TOKEN", "WAZUH_PASS") if k in os.environ]}}, open("{out}", "w"))
PY
""")
    py.chmod(0o755)
    return py, out


def run(stub, cmd, *extra, **env):
    py, out = stub
    e = {k: v for k, v in os.environ.items() if not k.startswith(("ASPM_", "STUB_"))}
    e.update({"ASPM_MAINT_PYTHON": str(py), "ASPM_IDENTITY_DB_URL": APP_URL, "ASPM_DB_OWNER_PASSWORD": OWNER_PW,
              "ASPM_SECRET_KEY": "k" * 40, "ASPM_TOTP_ENCRYPTION_KEYS": "fernetvalue", "DOJO_TOKEN": "t1", "DT_TOKEN": "t2",
              "ASPM_DOJO_WRITE_TOKEN": "t3", "WAZUH_PASS": "t4"})
    e.update({k: v for k, v in env.items() if v is not None})
    for k in [k for k, v in env.items() if v is None]:
        e.pop(k, None)
    return subprocess.run(["sh", str(SH), *([cmd] if cmd else []), *extra], env=e, capture_output=True, text=True)


def seen(stub):
    return json.loads(stub[1].read_text())


def test_flush_and_housekeeping_run_the_maintenance_module_as_the_application_role(stub):
    for cmd in ("flush", "housekeeping"):
        r = run(stub, cmd)
        assert r.returncode == 0, r.stderr
        s = seen(stub)
        assert s["args"] == ["-m", "aspm_api.identity.maintenance", cmd]
        assert s["url"] == APP_URL and s["owner_pw_present"] is False
        assert "ASPM_SECRET_KEY" in s["api_secrets"], "the application-role jobs need the API's keys"


def test_purge_runs_audit_purge_as_the_owner_role_with_no_api_secret(stub):
    r = run(stub, "purge")
    assert r.returncode == 0, r.stderr
    s = seen(stub)
    assert s["args"] == ["-m", "aspm_api.identity.audit_purge"]
    assert s["url"] == f"postgresql+psycopg://aspm_owner:{OWNER_PW}@127.0.0.1:5433/aspm_identity"
    assert s["api_secrets"] == [] and s["owner_pw_present"] is False, "only the URL carries the owner credential; nothing else of the API's"


def test_purge_passes_dry_run_and_nothing_else(stub):
    assert run(stub, "purge", "--dry-run").returncode == 0
    assert seen(stub)["args"] == ["-m", "aspm_api.identity.audit_purge", "--dry-run"]
    assert run(stub, "purge", "--batch=1").returncode == 2
    assert run(stub, "flush", "--dry-run").returncode == 2


def test_host_and_port_are_replaced_for_the_container_network(stub):
    run(stub, "flush", ASPM_DB_HOSTPORT="identity-db:5432")
    assert seen(stub)["url"] == "postgresql+psycopg://aspm_app:APPPASSWORD123@identity-db:5432/aspm_identity"
    run(stub, "purge", ASPM_DB_HOSTPORT="identity-db:5432")
    assert seen(stub)["url"].endswith("@identity-db:5432/aspm_identity") and "aspm_owner:" in seen(stub)["url"]


def test_missing_module_is_reported_not_guessed(stub):
    r = run(stub, "purge", STUB_HAS_MODULE="0")
    assert r.returncode == 69 and "this build has no aspm_api.identity.audit_purge" in r.stderr
    assert not stub[1].exists()


@pytest.mark.parametrize("kwargs,expect", [({"cmd": ""}, "usage"), ({"cmd": "drop"}, "usage")])
def test_bad_arguments(stub, kwargs, expect):
    r = run(stub, kwargs["cmd"])
    assert r.returncode == 2 and expect in r.stderr


def test_purge_needs_a_clean_owner_password_and_flush_does_not_need_one(stub):
    assert run(stub, "purge", ASPM_DB_OWNER_PASSWORD=None).returncode == 2
    assert run(stub, "purge", ASPM_DB_OWNER_PASSWORD="a:b@c").returncode == 2
    assert run(stub, "flush", ASPM_DB_OWNER_PASSWORD=None).returncode == 0


def test_no_password_is_printed(stub):
    for cmd in ("flush", "housekeeping", "purge"):
        r = run(stub, cmd)
        assert "APPPASSWORD123" not in r.stdout + r.stderr and OWNER_PW not in r.stdout + r.stderr


def test_aspm_web_maintenance_rejects_unknown_subcommands(initialised):
    r = run_web(initialised, "maintenance", "drop-everything", check=False)
    assert r.returncode != 0 and "flush|housekeeping|purge" in r.stderr


@pytest.mark.skipif(not compose_available(), reason="docker compose not available")
def test_maintenance_service_is_a_profiled_one_shot_with_owner_secrets_but_no_published_ports(project):
    raw = yaml.safe_load((project / "compose/api.yml").read_text())["services"]["identity-maintenance"]
    assert raw["profiles"] == ["tools"], "it must never start with `up`"
    assert raw["entrypoint"] == ["/usr/local/bin/aspm-api-maintenance"] and raw["restart"] == "no"
    assert raw["networks"] == ["identity"] and "ports" not in raw and "volumes" not in raw
    assert raw["read_only"] is True and raw["cap_drop"] == ["ALL"]
    assert raw["environment"]["ASPM_DB_HOSTPORT"] == "identity-db:5432"
    assert yaml.safe_load((project / "compose/api.yml").read_text())["services"]["identity-migrate"]["environment"]["ASPM_DB_HOSTPORT"] == "identity-db:5432"


@pytest.mark.skipif(not compose_available(), reason="docker compose not available")
def test_api_and_proxy_services_do_not_include_the_maintenance_job(initialised):
    cfg = compose_config(initialised)
    assert "identity-maintenance" not in cfg["services"], "profile tools: not part of the default service set"
