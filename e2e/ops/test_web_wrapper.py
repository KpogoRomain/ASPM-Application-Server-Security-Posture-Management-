"""Step A: deploy/bin/aspm-web init / check / config, in a throw-away project folder."""
import base64
import os
import re
import stat

import pytest

from conftest import compose_available, run_web


def vals(path):
    out = {}
    for line in path.read_text().splitlines():
        if line and not line.startswith("#") and "=" in line:
            k, _, v = line.partition("=")
            out[k] = v
    return out


def test_init_creates_private_files_and_prints_no_secret(project):
    r = run_web(project, "init")
    sd = project / "deploy" / "web-secrets"
    assert stat.S_IMODE(sd.stat().st_mode) == 0o700
    for n in ("identity-db.env", "api.env", "web.env"):
        assert stat.S_IMODE((sd / n).stat().st_mode) == 0o600, n
    db, api = vals(sd / "identity-db.env"), vals(sd / "api.env")
    printed = r.stdout + r.stderr
    for secret in (*db.values(), api["ASPM_SECRET_KEY"], api["ASPM_TOTP_ENCRYPTION_KEYS"], "pw-from-env"):
        assert secret not in printed


def test_generated_values_have_the_required_shape(initialised):
    sd = initialised / "deploy" / "web-secrets"
    db, api = vals(sd / "identity-db.env"), vals(sd / "api.env")
    assert len({db["POSTGRES_PASSWORD"], db["ASPM_DB_OWNER_PASSWORD"], db["ASPM_DB_APP_PASSWORD"]}) == 3
    for v in db.values():
        assert re.fullmatch(r"[0-9a-f]{48}", v)
    assert re.fullmatch(r"[0-9a-f]{64}", api["ASPM_SECRET_KEY"])
    key = api["ASPM_TOTP_ENCRYPTION_KEYS"]
    assert len(key) == 44 and len(base64.urlsafe_b64decode(key)) == 32          # a valid Fernet key
    assert api["ASPM_IDENTITY_DB_URL"] == f"postgresql+psycopg://aspm_app:{db['ASPM_DB_APP_PASSWORD']}@identity-db:5432/aspm_identity"
    assert db["POSTGRES_PASSWORD"] not in (initialised / "deploy/web-secrets/api.env").read_text()
    assert db["ASPM_DB_OWNER_PASSWORD"] not in (initialised / "deploy/web-secrets/api.env").read_text()


def test_orchestrator_tokens_are_never_copied_but_wazuh_read_settings_are(initialised):
    api = vals(initialised / "deploy/web-secrets/api.env")
    assert api["DOJO_TOKEN"] == "" and api["DT_TOKEN"] == "" and api["ASPM_DOJO_WRITE_TOKEN"] == ""
    assert api["WAZUH_INDEXER_URL"] == "https://wazuh.example:9200" and api["WAZUH_PASS"] == "pw-from-env"
    assert "orchestrator-dojo-token-value" not in (initialised / "deploy/web-secrets/api.env").read_text()


def test_init_is_idempotent_and_never_overwrites(initialised):
    sd = initialised / "deploy" / "web-secrets"
    before = {n: (sd / n).read_text() for n in ("identity-db.env", "api.env", "web.env")}
    r = run_web(initialised, "init")
    assert r.stdout.count("kept") == 3
    assert before == {n: (sd / n).read_text() for n in before}


def test_systemd_mode_points_at_the_loopback_port_and_sets_paths(project):
    run_web(project, "init", "--mode", "systemd")
    api = vals(project / "deploy/web-secrets/api.env")
    assert "@127.0.0.1:5433/aspm_identity" in api["ASPM_IDENTITY_DB_URL"]
    assert api["ASPM_CONFIG"].endswith("/config/aspm.yml") and api["ASPM_DATA_DIR"].startswith("/")
    assert vals(project / "deploy/web-secrets/web.env")["ASPM_WEB_MODE"] == "systemd"
    assert api["ASPM_API_CONTRACTS_DIR"].endswith("/contracts")
    assert api["ASPM_TRUSTED_PROXIES"] == "127.0.0.1/32" and api["ASPM_API_REDACT_FROM_SECRETS_FILE"] == "false"


def test_check_passes_with_separate_credentials(initialised):
    api = initialised / "deploy/web-secrets/api.env"
    api.write_text(api.read_text().replace("DOJO_TOKEN=\n", "DOJO_TOKEN=reader-key\n").replace("DT_TOKEN=\n", "DT_TOKEN=dt-reader-key\n"))
    r = run_web(initialised, "check", check=False)
    if compose_available():
        assert r.returncode == 0, r.stdout + r.stderr
        assert "check ok" in r.stdout
    assert "SHARED" not in r.stdout


def test_check_refuses_the_orchestrators_dojo_token(initialised):
    api = initialised / "deploy/web-secrets/api.env"
    api.write_text(api.read_text().replace("DOJO_TOKEN=\n", "DOJO_TOKEN=orchestrator-dojo-token-value\n"))
    r = run_web(initialised, "check", check=False)
    assert r.returncode != 0 and "SHARED  DOJO_TOKEN" in r.stdout
    assert "orchestrator-dojo-token-value" not in r.stdout + r.stderr


def test_check_refuses_write_token_equal_to_orchestrator_token(initialised):
    api = initialised / "deploy/web-secrets/api.env"
    api.write_text(api.read_text().replace("ASPM_DOJO_WRITE_TOKEN=\n", "ASPM_DOJO_WRITE_TOKEN=orchestrator-dojo-token-value\n"))
    r = run_web(initialised, "check", check=False)
    assert r.returncode != 0 and "ASPM_DOJO_WRITE_TOKEN" in r.stdout


def test_check_refuses_loose_modes_and_database_owner_password_in_api_env(initialised):
    sd = initialised / "deploy/web-secrets"
    os.chmod(sd / "api.env", 0o644)
    (sd / "api.env").write_text((sd / "api.env").read_text() + "ASPM_DB_OWNER_PASSWORD=x\n")
    r = run_web(initialised, "check", check=False)
    assert r.returncode != 0 and "MODE" in r.stdout and "LEAK" in r.stdout


def test_check_refuses_a_url_that_is_not_the_restricted_role(initialised):
    api = initialised / "deploy/web-secrets/api.env"
    api.write_text(api.read_text().replace("//aspm_app:", "//aspm_owner:"))
    r = run_web(initialised, "check", check=False)
    assert r.returncode != 0 and "ROLE" in r.stdout


@pytest.mark.skipif(not compose_available(), reason="docker compose plugin not available")
def test_config_command_never_prints_secrets_and_lists_the_web_services(initialised):
    sd = initialised / "deploy/web-secrets"
    r = run_web(initialised, "config")
    assert "identity-db" in r.stdout and "identity-migrate" in r.stdout and "\n  api:" in r.stdout
    for secret in (*vals(sd / "identity-db.env").values(), vals(sd / "api.env")["ASPM_SECRET_KEY"], vals(sd / "api.env")["ASPM_TOTP_ENCRYPTION_KEYS"]):
        assert secret not in r.stdout + r.stderr


@pytest.mark.skipif(not compose_available(), reason="docker compose plugin not available")
def test_systemd_mode_adds_the_loopback_database_port(project):
    run_web(project, "init", "--mode", "systemd")
    r = run_web(project, "config")
    assert "127.0.0.1" in r.stdout and "5433" in r.stdout


def test_setup_sh_rewrites_cannot_drop_the_web_files(project):
    """The web console must not depend on .env or COMPOSE_FILE written by setup.sh."""
    text = (project / "deploy/bin/aspm-web").read_text()
    assert "compose/postgres.yml compose/api.yml compose/proxy.yml" in text
    assert ">> .env" not in text and ">>.env" not in text and "> .env" not in text


@pytest.mark.skipif(not compose_available(), reason="docker compose plugin not available")
def test_files_already_listed_by_setup_sh_are_not_added_twice(initialised):
    env = initialised / ".env"
    env.write_text(env.read_text().replace("COMPOSE_FILE='docker-compose.yml'", "COMPOSE_FILE='docker-compose.yml:compose/postgres.yml:compose/api.yml:compose/proxy.yml'"))
    r = run_web(initialised, "config")
    assert r.stdout.count("target: 443") == 1, "published ports must not be duplicated"
