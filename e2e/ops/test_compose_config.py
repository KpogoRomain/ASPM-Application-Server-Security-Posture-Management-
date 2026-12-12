"""Step A: what `docker compose config` resolves for the web console services. Needs the docker CLI with the compose plugin
(no daemon required)."""
import re
from pathlib import Path

import pytest
import yaml

from conftest import ROOT, compose_available, compose_config

pytestmark = pytest.mark.skipif(not compose_available(), reason="docker compose plugin not available")


@pytest.fixture()
def cfg(initialised):
    return compose_config(initialised), initialised


def mounts(svc):
    return svc.get("volumes", [])


def test_api_has_no_docker_socket_and_no_secrets_folder(cfg):
    c, proj = cfg
    api = c["services"]["api"]
    for m in mounts(api):
        assert "docker.sock" not in m["source"] and "docker.sock" not in m["target"]
        assert not str(m["source"]).rstrip("/").endswith("/secrets")
        assert "web-secrets" not in m["source"]
    assert not api.get("privileged")
    assert api.get("pid") != "host" and api.get("network_mode") != "host"


def test_api_data_dir_same_absolute_path_read_write(cfg):
    c, proj = cfg
    data = re.search(r"ASPM_DATA_DIR='([^']+)'", (proj / ".env").read_text()).group(1)
    m = [x for x in mounts(c["services"]["api"]) if x["target"] == data]
    assert len(m) == 1 and m[0]["source"] == data
    assert not m[0].get("read_only")
    assert c["services"]["api"]["environment"]["ASPM_DATA_DIR"] == data


def test_config_tools_templates_contracts_are_read_only(cfg):
    c, _ = cfg
    got = {Path(x["target"]).name: x for x in mounts(c["services"]["api"]) if x["target"].startswith("/app/")}
    assert set(got) == {"config", "tools", "templates", "contracts"}
    assert all(x.get("read_only") for x in got.values())
    assert all(x["bind"].get("create_host_path") is False for x in got.values())


def test_api_hardening_and_limits(cfg):
    c, _ = cfg
    api = c["services"]["api"]
    assert api["read_only"] is True
    assert "ALL" in api["cap_drop"] and api["cap_add"] == ["DAC_OVERRIDE"]
    assert "no-new-privileges:true" in api["security_opt"]
    assert int(api["mem_limit"]) == 640 * 1024 * 1024
    assert api["user"] == "0:0"
    ports = api["ports"]
    assert len(ports) == 1 and ports[0]["host_ip"] == "127.0.0.1" and ports[0]["target"] == 8000


def test_every_web_service_has_memory_limit_log_rotation_and_no_public_port(cfg):
    c, _ = cfg
    for name in ("identity-db", "identity-migrate", "api", "proxy"):
        s = c["services"][name]
        assert int(s["mem_limit"]) <= 640 * 1024 * 1024, name
        assert s["logging"]["options"]["max-size"] == "10m" and s["logging"]["options"]["max-file"] == "3", name
    assert "ports" not in c["services"]["identity-db"], "identity database must not be published in compose mode"
    for p in c["services"]["api"]["ports"]:
        assert p["host_ip"] == "127.0.0.1"


def test_identity_db_is_isolated_on_its_own_network(cfg):
    c, _ = cfg
    assert list(c["services"]["identity-db"]["networks"]) == ["identity"]
    assert set(c["services"]["api"]["networks"]) == {"default", "identity", "edge"}
    # no other service of the base stack is on the identity network
    for n, s in c["services"].items():
        if n not in ("identity-db", "identity-migrate", "api"):
            assert "identity" not in (s.get("networks") or {})
    for n, s in c["services"].items():
        if n not in ("api", "proxy"):
            assert "edge" not in (s.get("networks") or {})


def raw_service(name):
    return yaml.safe_load((ROOT / ("compose/api.yml" if name in ("api", "identity-migrate") else "compose/postgres.yml")).read_text())["services"][name]


def test_secret_files_are_split_by_privilege(cfg):
    """Which env files each service loads (from the source YAML), and what that means once Compose has merged them."""
    c, _ = cfg
    paths = lambda n: [Path(e["path"]).name for e in raw_service(n)["env_file"]]
    assert paths("api") == ["api.env"]
    assert paths("identity-db") == ["identity-db.env"]
    assert paths("identity-migrate") == ["identity-db.env", "api.env"]
    for n in ("identity-db", "identity-migrate", "api"):
        assert all(e["required"] for e in raw_service(n)["env_file"])
    # resolved view: the API process must not receive any database owner or superuser credential
    api_env = c["services"]["api"]["environment"]
    for forbidden in ("POSTGRES_PASSWORD", "ASPM_DB_OWNER_PASSWORD", "ASPM_DB_APP_PASSWORD"):
        assert forbidden not in api_env, forbidden
    assert "aspm_owner" not in api_env["ASPM_IDENTITY_DB_URL"] and "aspm_admin" not in api_env["ASPM_IDENTITY_DB_URL"]
    assert api_env["ASPM_IDENTITY_DB_URL"].startswith("postgresql+psycopg://aspm_app:")


def test_compose_files_hold_no_secret_variables_in_environment_blocks():
    for n in ("api", "identity-migrate", "identity-db"):
        env = raw_service(n).get("environment") or {}
        assert not [k for k in env if re.search(r"TOKEN|PASS|SECRET|KEY", k) and not k.endswith("_FILE")], (n, "secrets belong in the env files")


def test_start_order_db_then_migration_then_api(cfg):
    c, _ = cfg
    assert c["services"]["identity-migrate"]["depends_on"]["identity-db"]["condition"] == "service_healthy"
    assert c["services"]["api"]["depends_on"]["identity-migrate"]["condition"] == "service_completed_successfully"
    assert c["services"]["identity-migrate"]["pull_policy"] == "never"


def test_no_service_name_collides_with_dojo_or_dependency_track(initialised):
    base = {}
    names = []
    for f in ("docker-compose.yml", "compose/defectdojo.yml", "compose/dependency-track.yml", "compose/postgres.yml", "compose/api.yml", "compose/proxy.yml"):
        d = yaml.safe_load((ROOT / f).read_text())
        names += list((d.get("services") or {}).keys())
        for v in (d.get("volumes") or {}):
            base.setdefault("volumes", []).append(v)
    # orchestrator appears in docker-compose.yml only (compose/gvm.yml, not listed here, extends it on purpose)
    assert len(names) == len(set(names)), [n for n in names if names.count(n) > 1]
    assert len(base["volumes"]) == len(set(base["volumes"]))


def test_systemd_overlay_publishes_database_on_loopback_only(initialised):
    c = compose_config(initialised, extra_files=["deploy/compose/identity-db-hostport.yml"])
    ports = c["services"]["identity-db"]["ports"]
    assert len(ports) == 1 and ports[0]["host_ip"] == "127.0.0.1" and ports[0]["published"] == "5433"


def test_compose_files_use_only_documented_variables():
    doc = (ROOT / "docs/ops/env.md").read_text()
    found = set()
    for f in ("compose/postgres.yml", "compose/api.yml", "compose/proxy.yml", "deploy/compose/identity-db-hostport.yml", "deploy/compose/proxy-hostnet.yml"):
        found |= set(re.findall(r"\$\{([A-Z][A-Z0-9_]*)", (ROOT / f).read_text()))
    # set by setup.sh in .env (not documented as web settings)
    from_setup = {"ASPM_VERSION", "ASPM_DATA_DIR", "TZ", "COMPOSE_PROJECT_NAME", "DT_POSTGRES_IMAGE"}
    missing = sorted(v for v in found - from_setup if v not in doc)
    assert not missing, f"not documented in docs/ops/env.md: {missing}"


def test_compose_files_contain_no_secret_literals():
    for f in ("compose/postgres.yml", "compose/api.yml", "compose/proxy.yml"):
        text = (ROOT / f).read_text()
        assert not re.search(r"(?im)^\s*(POSTGRES_PASSWORD|ASPM_SECRET_KEY|ASPM_TOTP_ENCRYPTION_KEYS|\w*TOKEN|\w*PASS)\s*:\s*[^$\s#]", text), f


def test_api_trusts_forwarded_for_only_from_the_edge_network(cfg):
    c, _ = cfg
    subnet = c["networks"]["edge"]["ipam"]["config"][0]["subnet"]
    assert subnet == "172.31.250.0/28"
    assert c["services"]["api"]["environment"]["ASPM_TRUSTED_PROXIES"] == subnet
    assert list(c["services"]["proxy"]["networks"]) == ["edge"]


def test_api_environment_matches_coordinator_facts(cfg):
    c, _ = cfg
    env = c["services"]["api"]["environment"]
    assert env["ASPM_API_CONTRACTS_DIR"] == "/app/contracts"          # CHANGELOG 1.2.3
    assert env["ASPM_API_REDACT_FROM_SECRETS_FILE"] == "false"        # secrets/ is not mounted
    assert "ASPM_COOKIE_SECURE" not in env, "must stay at its secure default"


def test_proxy_is_hardened_published_on_80_and_443_and_depends_on_a_healthy_api(cfg):
    c, _ = cfg
    p = c["services"]["proxy"]
    assert sorted(x["target"] for x in p["ports"]) == [80, 443]
    assert p["read_only"] is True and "ALL" in p["cap_drop"]
    assert sorted(p["cap_add"]) == ["DAC_READ_SEARCH", "NET_BIND_SERVICE"]
    assert not any("docker.sock" in m["source"] for m in p["volumes"])
    assert p["depends_on"]["api"]["condition"] == "service_healthy"
    targets = {m["target"]: m for m in p["volumes"]}
    for t in ("/etc/caddy", "/srv/spa", "/certs"):
        assert targets[t]["read_only"] is True
    assert p["environment"]["ASPM_TLS_MODE"] == "internal" and p["environment"]["ASPM_WEB_HOSTNAME"] == "aspm.internal"
    assert p["environment"]["ASPM_API_UPSTREAM"] == "api:8000"


def test_systemd_overlay_puts_the_proxy_on_the_host_network_pointing_at_loopback(initialised):
    c = compose_config(initialised, extra_files=["deploy/compose/identity-db-hostport.yml", "deploy/compose/proxy-hostnet.yml"])
    p = c["services"]["proxy"]
    assert p["network_mode"] == "host"
    assert "ports" not in p and "networks" not in p and "depends_on" not in p
    assert p["environment"]["ASPM_API_UPSTREAM"] == "127.0.0.1:8000"
