#!/usr/bin/env python3
"""Validate every setting of the ASPM web console without ever printing a value.

    deploy/bin/aspm-web check-env            (this file is called by it)

It reads .env, deploy/web-secrets/{identity-db,api,web}.env and the TLS files. Each output line is
    LEVEL  TAG  NAME  message
where LEVEL is FAIL or WARN. Only NAMES appear, never values. Exit code 1 when anything FAILs.
Standard library only, so it runs with the system python3.
"""
from __future__ import annotations

import base64
import ipaddress
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

SECRETS = "deploy/web-secrets"
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
MEM_RE = re.compile(r"^[1-9][0-9]*[mMgG]$")
PRIVATE_SUFFIXES = (".internal", ".local", ".lan", ".home", ".corp", ".localdomain", ".test", ".example", ".invalid", ".localhost")


def parse_env(path: Path) -> dict:
    out: dict = {}
    if not path.is_file():
        return out
    for raw in path.read_text(errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k = k.strip()
        if k.startswith("export "):
            k = k[7:].strip()
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        out[k] = v
    return out


def valid_fernet(key: str) -> bool:
    try:
        return len(base64.urlsafe_b64decode(key.encode())) == 32
    except Exception:  # noqa: BLE001 - never echo the key
        return False


def valid_url(v: str) -> bool:
    return bool(re.match(r"^https?://[^\s/@]+(:[0-9]+)?(/\S*)?$", v))


class Report:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.fails = 0
        self.warns = 0

    def fail(self, tag: str, name: str, msg: str) -> None:
        self.fails += 1
        self.lines.append(f"FAIL  {tag:<7} {name}  {msg}")

    def warn(self, tag: str, name: str, msg: str) -> None:
        self.warns += 1
        self.lines.append(f"WARN  {tag:<7} {name}  {msg}")


def run(root: Path, mode_override: str | None = None, strict_files: bool = True) -> Report:  # noqa: C901 - one flat list of checks
    r = Report()
    sd = root / SECRETS
    env = parse_env(root / ".env")
    db = parse_env(sd / "identity-db.env")
    api = parse_env(sd / "api.env")
    web = parse_env(sd / "web.env")
    # shell environment wins, like in aspm-web (web.env is sourced, then the caller's variables stay)
    mode = mode_override or os.environ.get("ASPM_WEB_MODE") or web.get("ASPM_WEB_MODE") or "compose"
    w = lambda k, d="": os.environ.get(k) or web.get(k) or d  # noqa: E731

    # ---- files and modes
    if not (root / ".env").is_file():
        r.fail("MISSING", ".env", "not found: run ./setup.sh first")
    if sd.is_dir():
        if stat.S_IMODE(sd.stat().st_mode) != 0o700:
            r.fail("MODE", SECRETS, f"is {stat.S_IMODE(sd.stat().st_mode):o}, must be 700 (chmod 700 {SECRETS})")
    else:
        r.fail("MISSING", SECRETS, "folder not found: run deploy/bin/aspm-web init")
    for name in ("identity-db.env", "api.env", "web.env"):
        p = sd / name
        if not p.is_file():
            r.fail("MISSING", f"{SECRETS}/{name}", "not found: run deploy/bin/aspm-web init")
        elif stat.S_IMODE(p.stat().st_mode) != 0o600:
            r.fail("MODE", f"{SECRETS}/{name}", f"is {stat.S_IMODE(p.stat().st_mode):o}, must be 600 (chmod 600 {SECRETS}/{name})")

    if mode not in ("compose", "systemd"):
        r.fail("VALUE", "ASPM_WEB_MODE", "must be compose or systemd")
        mode = "compose"

    # ---- project paths
    data_dir = env.get("ASPM_DATA_DIR", "")
    if not data_dir.startswith("/"):
        r.fail("DATA", "ASPM_DATA_DIR", "in .env is not an absolute path")
    elif not Path(data_dir).is_dir():
        r.fail("DATA", "ASPM_DATA_DIR", "folder from .env does not exist")
    if not (root / "contracts").is_dir():
        r.fail("MISSING", "contracts/", "folder not found at the project root")
    if not (root / "backend").is_dir():
        r.fail("MISSING", "backend/", "folder not found at the project root (the API code)")
    if mode == "compose" and not env.get("ASPM_VERSION"):
        r.fail("MISSING", "ASPM_VERSION", "not in .env: run ./setup.sh first")
    if mode == "systemd" and not (root / ".venv" / "bin" / "uvicorn").exists():
        r.fail("MISSING", ".venv", "uvicorn is not installed in the project virtualenv: .venv/bin/pip install -e . \"backend[postgres]\"")
    if not (root / "frontend" / "dist" / "index.html").is_file():
        r.warn("SPA", "frontend/dist", "no built front end: the proxy will show a placeholder page")
    if shutil.which("docker") is None:
        r.fail("DOCKER", "docker", "command not found")
    else:
        try:
            ok = subprocess.run(["docker", "compose", "version"], capture_output=True, timeout=20).returncode == 0
        except (OSError, subprocess.SubprocessError):
            ok = False
        if not ok:
            r.fail("DOCKER", "docker compose", "plugin not available")

    # ---- identity-db.env
    pw_keys = ("POSTGRES_PASSWORD", "ASPM_DB_OWNER_PASSWORD", "ASPM_DB_APP_PASSWORD")
    for k in pw_keys:
        v = db.get(k, "")
        if not v:
            r.fail("EMPTY", k, "in identity-db.env")
        elif not re.fullmatch(r"[A-Za-z0-9]{24,}", v):
            r.fail("FORMAT", k, "must be at least 24 letters and digits only (aspm-web init generates one)")
    vals = [db.get(k, "") for k in pw_keys if db.get(k)]
    if len(vals) != len(set(vals)):
        r.fail("REUSED", "identity-db.env", "the three database passwords must all differ")

    # ---- api.env: secrets that must not be here
    for k in pw_keys:
        if k in api:
            r.fail("LEAK", k, "is in api.env: the API must never receive the database owner or superuser password; remove it")

    # ---- api.env: identity database
    url = api.get("ASPM_IDENTITY_DB_URL", "")
    if not url:
        r.fail("EMPTY", "ASPM_IDENTITY_DB_URL", "in api.env")
    else:
        m = re.match(r"^postgresql\+psycopg://([^:@/]+):([^@/]*)@([^:/]+):([0-9]+)/([A-Za-z0-9_]+)$", url)
        if not m:
            r.fail("FORMAT", "ASPM_IDENTITY_DB_URL", "must look like postgresql+psycopg://aspm_app:<password>@<host>:<port>/aspm_identity")
        else:
            user, pw, host, port, dbname = m.groups()
            if user != "aspm_app":
                r.fail("ROLE", "ASPM_IDENTITY_DB_URL", "must use the role aspm_app")
            if db.get("ASPM_DB_APP_PASSWORD") and pw != db["ASPM_DB_APP_PASSWORD"]:
                r.fail("PASSWD", "ASPM_IDENTITY_DB_URL", "password differs from ASPM_DB_APP_PASSWORD in identity-db.env: the API could not log in")
            if dbname != "aspm_identity":
                r.fail("VALUE", "ASPM_IDENTITY_DB_URL", "database name must be aspm_identity")
            want_host, want_port = ("identity-db", "5432") if mode == "compose" else ("127.0.0.1", w("ASPM_IDENTITY_DB_PORT", "5433"))
            if (host, port) != (want_host, want_port):
                r.fail("TARGET", "ASPM_IDENTITY_DB_URL", f"host and port must be {want_host}:{want_port} in {mode} mode")
    sk = api.get("ASPM_SECRET_KEY", "")
    if not sk:
        r.fail("EMPTY", "ASPM_SECRET_KEY", "in api.env")
    elif len(sk) < 32:
        r.fail("FORMAT", "ASPM_SECRET_KEY", "must be at least 32 characters")
    keys = [k.strip() for k in api.get("ASPM_TOTP_ENCRYPTION_KEYS", "").split(",") if k.strip()]
    if not keys:
        r.fail("EMPTY", "ASPM_TOTP_ENCRYPTION_KEYS", "in api.env")
    elif not all(valid_fernet(k) for k in keys):
        r.fail("FORMAT", "ASPM_TOTP_ENCRYPTION_KEYS", "holds a value that is not a Fernet key (44 characters of URL-safe base64)")

    # ---- api.env: integrations and credential separation
    orch = {k: env.get(k, "") for k in ("DOJO_TOKEN", "DT_TOKEN")}
    for k in ("DOJO_TOKEN", "DT_TOKEN"):
        v = api.get(k, "")
        if not v:
            r.warn("EMPTY", k, "in api.env: that integration will answer UPSTREAM_UNAVAILABLE")
        elif orch[k] and v == orch[k]:
            r.fail("SHARED", k, "in api.env equals the orchestrator's token in .env: create a separate read-only credential")
    wt = api.get("ASPM_DOJO_WRITE_TOKEN", "")
    if wt and wt in (orch["DOJO_TOKEN"], api.get("DOJO_TOKEN", "")):
        r.fail("SHARED", "ASPM_DOJO_WRITE_TOKEN", "equals a read token or the orchestrator's DOJO_TOKEN: use a separate Maintainer user")
    if not wt:
        r.warn("EMPTY", "ASPM_DOJO_WRITE_TOKEN", "in api.env: asset create, edit and pause and the enrich.run command (answers 501) are unavailable (intended unless you need them)")
    for k in ("ASPM_DOJO_PUBLIC_URL", "WAZUH_INDEXER_URL", "WAZUH_API_URL"):
        if api.get(k) and not valid_url(api[k]):
            r.fail("FORMAT", k, "must be an http:// or https:// URL")
    for a, b in (("WAZUH_USER", "WAZUH_PASS"), ("WAZUH_API_USER", "WAZUH_API_PASS")):
        if bool(api.get(a)) != bool(api.get(b)):
            r.fail("PAIR", f"{a}/{b}", "set both or neither")
    if api.get("WAZUH_INDEXER_URL") and not api.get("WAZUH_USER"):
        r.warn("EMPTY", "WAZUH_USER", "WAZUH_INDEXER_URL is set without credentials")

    # ---- api.env: security switches
    tp = [x.strip() for x in api.get("ASPM_TRUSTED_PROXIES", "").split(",") if x.strip()]
    if mode == "systemd":
        if not tp:
            r.fail("EMPTY", "ASPM_TRUSTED_PROXIES", "in api.env: must contain 127.0.0.1/32 (the proxy runs on this host), otherwise every client looks like 127.0.0.1")
        for x in tp:
            try:
                ipaddress.ip_network(x, strict=False)
            except ValueError:
                r.fail("FORMAT", "ASPM_TRUSTED_PROXIES", "holds an entry that is not an IP address or network")
                break
        else:
            if tp and not any(ipaddress.ip_address("127.0.0.1") in ipaddress.ip_network(x, strict=False) for x in tp):
                r.fail("VALUE", "ASPM_TRUSTED_PROXIES", "does not include 127.0.0.1")
    elif tp:
        r.warn("VALUE", "ASPM_TRUSTED_PROXIES", "in api.env is ignored in compose mode: compose/api.yml sets it from ASPM_EDGE_SUBNET")
    for k in ("ASPM_COOKIE_SECURE", "ASPM_MFA_REQUIRED", "ASPM_BOOTSTRAP_REQUIRE_TOKEN"):
        v = api.get(k, "").lower()
        if v and v not in ("true", "false", "1", "0", "yes", "no"):
            r.fail("FORMAT", k, "must be true or false")
        elif v in ("false", "0", "no"):
            r.warn("INSECURE", k, "is off: acceptable for development only, never in production")
    for k in ("ASPM_ARGON2_TIME_COST", "ASPM_ARGON2_MEMORY_KIB"):
        if k in api:
            r.fail("TESTONLY", k, "weakens password hashing and exists for tests only: remove it")
    for k in ("ASPM_SESSION_IDLE_MINUTES", "ASPM_SESSION_ABSOLUTE_HOURS", "ASPM_API_SSE_MAX_SECONDS"):
        if api.get(k) and not api[k].isdigit():
            r.fail("FORMAT", k, "must be a whole number")
    if mode == "systemd":
        if not api.get("ASPM_CONFIG") or not Path(api["ASPM_CONFIG"]).is_file():
            r.fail("PATH", "ASPM_CONFIG", "in api.env must be the path of config/aspm.yml (systemd mode)")
        if not api.get("ASPM_DATA_DIR") or not Path(api["ASPM_DATA_DIR"]).is_dir():
            r.fail("PATH", "ASPM_DATA_DIR", "in api.env must be the data folder (systemd mode)")
        elif data_dir and api["ASPM_DATA_DIR"] != data_dir:
            r.fail("PATH", "ASPM_DATA_DIR", "in api.env differs from .env: the API and the daemon must use the same folder")
        if not api.get("ASPM_API_CONTRACTS_DIR") or not Path(api["ASPM_API_CONTRACTS_DIR"]).is_dir():
            r.fail("PATH", "ASPM_API_CONTRACTS_DIR", "in api.env must be the contracts folder (systemd mode)")
        if api.get("ASPM_API_REDACT_FROM_SECRETS_FILE", "").lower() != "false":
            r.warn("VALUE", "ASPM_API_REDACT_FROM_SECRETS_FILE", "should be false: the unit hides secrets/ from the API (docs/ops/env.md section 10)")

    # ---- web.env: deployment settings
    host = w("ASPM_WEB_HOSTNAME", "aspm.internal")
    tls = w("ASPM_TLS_MODE", "internal")
    if not HOSTNAME_RE.match(host.lower()):
        r.fail("FORMAT", "ASPM_WEB_HOSTNAME", "must be a DNS name such as aspm.internal or aspm.example.org (no scheme, no port, no IP address)")
    elif re.fullmatch(r"[0-9.]+", host):
        r.fail("FORMAT", "ASPM_WEB_HOSTNAME", "must be a DNS name, not an IP address")
    if tls not in ("internal", "acme", "custom"):
        r.fail("VALUE", "ASPM_TLS_MODE", "must be internal, acme or custom")
    if tls == "acme":
        email = w("ASPM_ACME_EMAIL")
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            r.fail("EMPTY", "ASPM_ACME_EMAIL", "a valid address is required in acme mode")
        if "." not in host or host.lower().endswith(PRIVATE_SUFFIXES):
            r.fail("VALUE", "ASPM_WEB_HOSTNAME", "a private name cannot get a public certificate: use a name from a domain you own, or ASPM_TLS_MODE=internal")
    if tls == "custom":
        cert, key = root / SECRETS / "tls" / "fullchain.pem", root / SECRETS / "tls" / "privkey.pem"
        if not cert.is_file() or not key.is_file():
            r.fail("MISSING", f"{SECRETS}/tls", "fullchain.pem and privkey.pem are required in custom mode")
        elif shutil.which("openssl"):
            pub_c = subprocess.run(["openssl", "x509", "-noout", "-pubkey", "-in", str(cert)], capture_output=True, text=True)
            pub_k = subprocess.run(["openssl", "pkey", "-pubout", "-in", str(key)], capture_output=True, text=True)
            if pub_c.returncode != 0 or pub_k.returncode != 0:
                r.fail("CERT", "tls", "fullchain.pem or privkey.pem cannot be read as PEM")
            elif pub_c.stdout != pub_k.stdout:
                r.fail("CERT", "tls", "the private key does not belong to the certificate")
            else:
                if subprocess.run(["openssl", "x509", "-noout", "-checkend", "0", "-in", str(cert)], capture_output=True).returncode != 0:
                    r.fail("CERT", "tls", "the certificate has expired")
                elif subprocess.run(["openssl", "x509", "-noout", "-checkend", str(14 * 86400), "-in", str(cert)], capture_output=True).returncode != 0:
                    r.warn("CERT", "tls", "the certificate expires within 14 days")
                names = subprocess.run(["openssl", "x509", "-noout", "-ext", "subjectAltName", "-in", str(cert)], capture_output=True, text=True).stdout
                if names and f"dns:{host.lower()}" not in names.lower() and "dns:*." not in names.lower():
                    r.warn("CERT", "tls", "the certificate does not list ASPM_WEB_HOSTNAME as a name")
        else:
            r.warn("CERT", "tls", "openssl not found: certificate and key were not cross-checked")
        if key.is_file() and stat.S_IMODE(key.stat().st_mode) & 0o077:
            r.warn("MODE", f"{SECRETS}/tls/privkey.pem", "is readable by others: chmod 600")
    for k, d in (("ASPM_API_PORT", "8000"), ("ASPM_IDENTITY_DB_PORT", "5433"), ("ASPM_HTTP_PORT", "80"),
                 ("ASPM_HTTPS_PORT", "443"), ("ASPM_PROXY_HEALTH_PORT", "8081")):
        v = w(k, d)
        if not (v.isdigit() and 1 <= int(v) <= 65535):
            r.fail("FORMAT", k, "must be a port number (1 to 65535)")
    for k in ("ASPM_API_MEM", "ASPM_IDENTITY_DB_MEM", "ASPM_PROXY_MEM"):
        if w(k) and not MEM_RE.match(w(k)):
            r.fail("FORMAT", k, "must look like 640m or 1g")
    for k in ("ASPM_API_BIND", "ASPM_PROXY_BIND"):
        if w(k):
            try:
                ipaddress.ip_address(w(k))
            except ValueError:
                r.fail("FORMAT", k, "must be an IP address")
    if w("ASPM_EDGE_SUBNET"):
        try:
            ipaddress.ip_network(w("ASPM_EDGE_SUBNET"), strict=True)
        except ValueError:
            r.fail("FORMAT", "ASPM_EDGE_SUBNET", "must be a network such as 172.31.250.0/28")
    if w("ASPM_API_USER") and not re.fullmatch(r"[0-9]+:[0-9]+", w("ASPM_API_USER")):
        r.fail("FORMAT", "ASPM_API_USER", "must be <uid>:<gid>")
    if mode == "compose" and w("ASPM_API_USER", "0:0") != "0:0":
        r.warn("VALUE", "ASPM_API_USER", "non-root API in compose mode: the data folder and state.db must be writable for that user")
    # backups of the identity database
    if w("ASPM_BACKUP_KEEP") and not (w("ASPM_BACKUP_KEEP").isdigit() and int(w("ASPM_BACKUP_KEEP")) >= 1):
        r.fail("FORMAT", "ASPM_BACKUP_KEEP", "must be a whole number of at least 1")
    if w("ASPM_BACKUP_DIR") and not w("ASPM_BACKUP_DIR").startswith("/"):
        r.fail("FORMAT", "ASPM_BACKUP_DIR", "must be an absolute path")
    # images: a tag can move, a digest cannot (aspm-web pin-images writes the digests)
    for k in ("ASPM_PROXY_IMAGE", "ASPM_API_PYTHON_IMAGE", "ASPM_IDENTITY_DB_IMAGE"):
        if "@sha256:" not in w(k):
            r.warn("PIN", k, "not pinned by digest: run  deploy/bin/aspm-web pin-images")
        elif not re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", w(k)):
            r.fail("FORMAT", k, "must look like name:tag@sha256:<64 hex digits>")
    return r


def main(argv: list[str]) -> int:
    root = Path(os.environ.get("ASPM_PROJECT_ROOT") or Path(__file__).resolve().parents[2]).resolve()
    mode = None
    if "--mode" in argv:
        mode = argv[argv.index("--mode") + 1]
    rep = run(root, mode)
    for line in rep.lines:
        print(line)
    mode_shown = mode or os.environ.get("ASPM_WEB_MODE") or parse_env(root / SECRETS / "web.env").get("ASPM_WEB_MODE") or "compose"
    if rep.fails:
        print(f"check FAILED: {rep.fails} problem(s), {rep.warns} warning(s)")
        return 1
    print(f"check ok (mode: {mode_shown}), {rep.warns} warning(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
