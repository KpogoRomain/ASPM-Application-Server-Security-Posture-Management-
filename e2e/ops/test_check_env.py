"""Step B: `aspm-web check-env` (deploy/bin/check_env.py) validates every setting and never prints a value."""
import base64
import importlib.util
import os
import shutil
import subprocess

import pytest

from conftest import ROOT, run_web

spec = importlib.util.spec_from_file_location("check_env", ROOT / "deploy/bin/check_env.py")
check_env = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_env)


def tags(rep, level="FAIL"):
    """(tag, name) of every line of that level; Docker availability is not what these tests are about."""
    out = []
    for line in rep.lines:
        parts = line.split()
        if parts[0] == level and "DOCKER" not in parts[1]:
            out.append((parts[1], parts[2]))
    return out


def edit(path, key, value):
    lines = path.read_text().splitlines()
    done = False
    for i, line in enumerate(lines):
        if line.startswith(key + "="):
            lines[i] = f"{key}={value}"
            done = True
    if not done:
        lines.append(f"{key}={value}")
    path.write_text("\n".join(lines) + "\n")


@pytest.fixture()
def good(initialised):
    api = initialised / "deploy/web-secrets/api.env"
    edit(api, "DOJO_TOKEN", "reader-key-0123")
    edit(api, "DT_TOKEN", "dt-reader-key-0123")
    edit(api, "ASPM_DOJO_WRITE_TOKEN", "maintainer-key-0123")
    return initialised


def test_a_fresh_valid_configuration_has_no_failure(good):
    rep = check_env.run(good)
    assert tags(rep) == [], rep.lines


def test_empty_integration_tokens_are_warnings_not_failures(initialised):
    rep = check_env.run(initialised)
    assert tags(rep) == []
    assert ("EMPTY", "DOJO_TOKEN") in tags(rep, "WARN") and ("EMPTY", "DT_TOKEN") in tags(rep, "WARN")


@pytest.mark.parametrize("file,key,value,expect", [
    ("api.env", "ASPM_SECRET_KEY", "short", ("FORMAT", "ASPM_SECRET_KEY")),
    ("api.env", "ASPM_SECRET_KEY", "", ("EMPTY", "ASPM_SECRET_KEY")),
    ("api.env", "ASPM_TOTP_ENCRYPTION_KEYS", "not-a-fernet-key", ("FORMAT", "ASPM_TOTP_ENCRYPTION_KEYS")),
    ("api.env", "ASPM_TOTP_ENCRYPTION_KEYS", "", ("EMPTY", "ASPM_TOTP_ENCRYPTION_KEYS")),
    ("api.env", "ASPM_IDENTITY_DB_URL", "postgresql+psycopg://aspm_owner:x@identity-db:5432/aspm_identity", ("ROLE", "ASPM_IDENTITY_DB_URL")),
    ("api.env", "ASPM_IDENTITY_DB_URL", "sqlite:////tmp/x.db", ("FORMAT", "ASPM_IDENTITY_DB_URL")),
    ("api.env", "ASPM_IDENTITY_DB_URL", "postgresql+psycopg://aspm_app:wrong@identity-db:5432/aspm_identity", ("PASSWD", "ASPM_IDENTITY_DB_URL")),
    ("api.env", "ASPM_IDENTITY_DB_URL", "postgresql+psycopg://aspm_app:PW@127.0.0.1:5433/aspm_identity", ("TARGET", "ASPM_IDENTITY_DB_URL")),
    ("api.env", "ASPM_ARGON2_TIME_COST", "1", ("TESTONLY", "ASPM_ARGON2_TIME_COST")),
    ("api.env", "POSTGRES_PASSWORD", "x", ("LEAK", "POSTGRES_PASSWORD")),
    ("api.env", "ASPM_DB_OWNER_PASSWORD", "x", ("LEAK", "ASPM_DB_OWNER_PASSWORD")),
    ("api.env", "ASPM_DOJO_PUBLIC_URL", "dojo.example", ("FORMAT", "ASPM_DOJO_PUBLIC_URL")),
    ("api.env", "WAZUH_PASS", "", ("PAIR", "WAZUH_USER/WAZUH_PASS")),
    ("api.env", "ASPM_COOKIE_SECURE", "maybe", ("FORMAT", "ASPM_COOKIE_SECURE")),
    ("api.env", "ASPM_SESSION_IDLE_MINUTES", "soon", ("FORMAT", "ASPM_SESSION_IDLE_MINUTES")),
    ("identity-db.env", "ASPM_DB_APP_PASSWORD", "short", ("FORMAT", "ASPM_DB_APP_PASSWORD")),
    ("web.env", "ASPM_WEB_HOSTNAME", "https://aspm.internal", ("FORMAT", "ASPM_WEB_HOSTNAME")),
    ("web.env", "ASPM_WEB_HOSTNAME", "10.0.0.5", ("FORMAT", "ASPM_WEB_HOSTNAME")),
    ("web.env", "ASPM_TLS_MODE", "letsencrypt", ("VALUE", "ASPM_TLS_MODE")),
    ("web.env", "ASPM_HTTPS_PORT", "99999", ("FORMAT", "ASPM_HTTPS_PORT")),
    ("web.env", "ASPM_API_MEM", "lots", ("FORMAT", "ASPM_API_MEM")),
    ("web.env", "ASPM_EDGE_SUBNET", "172.31.250.1/28", ("FORMAT", "ASPM_EDGE_SUBNET")),
    ("web.env", "ASPM_API_USER", "aspm", ("FORMAT", "ASPM_API_USER")),
    ("web.env", "ASPM_BACKUP_KEEP", "0", ("FORMAT", "ASPM_BACKUP_KEEP")),
    ("web.env", "ASPM_BACKUP_KEEP", "many", ("FORMAT", "ASPM_BACKUP_KEEP")),
    ("web.env", "ASPM_BACKUP_DIR", "backups", ("FORMAT", "ASPM_BACKUP_DIR")),
    ("web.env", "ASPM_API_PYTHON_IMAGE", "python:3.12-slim@sha256:nothex", ("FORMAT", "ASPM_API_PYTHON_IMAGE")),
])
def test_each_rule_reports_the_right_tag_and_name(good, file, key, value, expect):
    sd = good / "deploy/web-secrets"
    if value == "PW" or "PW@" in value:
        value = value.replace("PW", [l for l in (sd / "identity-db.env").read_text().splitlines() if l.startswith("ASPM_DB_APP_PASSWORD=")][0].split("=")[1])
    edit(sd / file, key, value)
    assert expect in tags(check_env.run(good)), check_env.run(good).lines


def test_identity_db_passwords_must_differ(good):
    sd = good / "deploy/web-secrets"
    same = [l for l in (sd / "identity-db.env").read_text().splitlines() if l.startswith("POSTGRES_PASSWORD=")][0].split("=")[1]
    edit(sd / "identity-db.env", "ASPM_DB_OWNER_PASSWORD", same)
    assert ("REUSED", "identity-db.env") in tags(check_env.run(good))


def test_credential_separation(good):
    api = good / "deploy/web-secrets/api.env"
    edit(api, "DOJO_TOKEN", "orchestrator-dojo-token-value")
    edit(api, "DT_TOKEN", "orchestrator-dt-token-value")
    edit(api, "ASPM_DOJO_WRITE_TOKEN", "reader-key-0123")
    t = tags(check_env.run(good))
    assert ("SHARED", "DOJO_TOKEN") in t and ("SHARED", "DT_TOKEN") in t
    edit(api, "DOJO_TOKEN", "reader-key-0123")
    assert ("SHARED", "ASPM_DOJO_WRITE_TOKEN") in tags(check_env.run(good))


def test_loose_modes_fail(good):
    sd = good / "deploy/web-secrets"
    os.chmod(sd / "api.env", 0o644)
    os.chmod(sd, 0o755)
    t = tags(check_env.run(good))
    assert ("MODE", "deploy/web-secrets/api.env") in t and ("MODE", "deploy/web-secrets") in t


def test_acme_needs_email_and_a_public_name(good):
    web = good / "deploy/web-secrets/web.env"
    edit(web, "ASPM_TLS_MODE", "acme")
    t = tags(check_env.run(good))
    assert ("EMPTY", "ASPM_ACME_EMAIL") in t and ("VALUE", "ASPM_WEB_HOSTNAME") in t        # aspm.internal cannot get a public certificate
    edit(web, "ASPM_WEB_HOSTNAME", "aspm.example.org")
    edit(web, "ASPM_ACME_EMAIL", "ops@example.org")
    assert tags(check_env.run(good)) == []


def make_cert(tmp, days=90, cn="aspm.example.org", keyname="privkey.pem", certname="fullchain.pem"):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp / keyname), "-out", str(tmp / certname),
                    "-days", str(days), "-subj", f"/CN={cn}", "-addext", f"subjectAltName=DNS:{cn}"], check=True, capture_output=True)
    os.chmod(tmp / keyname, 0o600)


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl not available")
def test_custom_certificate_is_cross_checked(good, tmp_path):
    web = good / "deploy/web-secrets/web.env"
    tls = good / "deploy/web-secrets/tls"
    edit(web, "ASPM_TLS_MODE", "custom")
    edit(web, "ASPM_WEB_HOSTNAME", "aspm.example.org")
    assert ("MISSING", "deploy/web-secrets/tls") in tags(check_env.run(good))
    make_cert(tls)
    rep = check_env.run(good)
    assert tags(rep) == [] and tags(rep, "WARN").count(("CERT", "tls")) == 0, rep.lines
    # a key that does not belong to the certificate
    other = tmp_path / "other"
    other.mkdir()
    make_cert(other)
    shutil.copy(other / "privkey.pem", tls / "privkey.pem")
    assert ("CERT", "tls") in tags(check_env.run(good))
    # a certificate that expires within 14 days only warns; one for another name warns too
    make_cert(tls, days=3)
    assert ("CERT", "tls") in tags(check_env.run(good), "WARN") and tags(check_env.run(good)) == []
    make_cert(tls, cn="other.example.org")
    assert ("CERT", "tls") in tags(check_env.run(good), "WARN")
    os.chmod(tls / "privkey.pem", 0o644)
    assert ("MODE", "deploy/web-secrets/tls/privkey.pem") in tags(check_env.run(good), "WARN")


def test_systemd_mode_requires_trusted_proxies_paths_and_matching_data_folder(project):
    run_web(project, "init", "--mode", "systemd")
    (project / ".venv/bin").mkdir(parents=True)
    (project / ".venv/bin/uvicorn").write_text("")
    api = project / "deploy/web-secrets/api.env"
    rep = check_env.run(project)
    assert tags(rep) == [], rep.lines
    edit(api, "ASPM_TRUSTED_PROXIES", "")
    assert ("EMPTY", "ASPM_TRUSTED_PROXIES") in tags(check_env.run(project))
    edit(api, "ASPM_TRUSTED_PROXIES", "10.0.0.0/8")
    assert ("VALUE", "ASPM_TRUSTED_PROXIES") in tags(check_env.run(project))
    edit(api, "ASPM_TRUSTED_PROXIES", "nonsense")
    assert ("FORMAT", "ASPM_TRUSTED_PROXIES") in tags(check_env.run(project))
    edit(api, "ASPM_TRUSTED_PROXIES", "127.0.0.1/32")
    edit(api, "ASPM_DATA_DIR", str(project))              # a real folder, but not the one in .env
    assert ("PATH", "ASPM_DATA_DIR") in tags(check_env.run(project))
    edit(api, "ASPM_API_CONTRACTS_DIR", "/no/such/dir")
    assert ("PATH", "ASPM_API_CONTRACTS_DIR") in tags(check_env.run(project))
    (project / ".venv/bin/uvicorn").unlink()
    assert (("MISSING", ".venv")) in tags(check_env.run(project))


def test_no_value_is_ever_printed_even_when_everything_is_wrong(good):
    sd = good / "deploy/web-secrets"
    secrets = {"ASPM_SECRET_KEY": "SECRETKEYVALUE-0123456789-abcdefghijklmnopqrstuvwxyz",
               "DOJO_TOKEN": "orchestrator-dojo-token-value", "ASPM_DOJO_WRITE_TOKEN": "orchestrator-dojo-token-value",
               "WAZUH_PASS": "wazuh-pass-VALUE", "ASPM_TOTP_ENCRYPTION_KEYS": "BADFERNETVALUE"}
    for k, v in secrets.items():
        edit(sd / "api.env", k, v)
    edit(sd / "api.env", "ASPM_IDENTITY_DB_URL", "postgresql+psycopg://aspm_owner:LEAKEDPASSWORD@somewhere:1/db")
    edit(sd / "api.env", "POSTGRES_PASSWORD", "SUPERUSERVALUE")
    edit(sd / "web.env", "ASPM_ACME_EMAIL", "person@private.example")
    r = run_web(good, "check-env", check=False)
    assert r.returncode != 0 and "check FAILED" in r.stdout
    out = r.stdout + r.stderr
    for v in (*secrets.values(), "LEAKEDPASSWORD", "SUPERUSERVALUE", "person@private.example") + tuple(
            l.split("=", 1)[1] for l in (sd / "identity-db.env").read_text().splitlines() if "=" in l and not l.startswith("#")):
        assert v not in out, "a value was printed"


def test_check_env_command_succeeds_on_a_valid_setup(good):
    r = run_web(good, "check-env", check=False)
    if shutil.which("docker"):
        assert "check ok" in r.stdout or "DOCKER" in r.stdout, r.stdout
    assert "check-env" in (good / "deploy/bin/aspm-web").read_text()
