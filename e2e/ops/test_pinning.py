"""Step C: pinned dependencies and images. docker is replaced by a shim; nothing is pulled or built."""
import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

from conftest import ROOT, run_web

LOCK = ROOT / "backend/requirements.lock.txt"
DIGEST = "sha256:" + "a" * 64


def lock_lines():
    assert LOCK.is_file(), "backend/requirements.lock.txt is missing: copy the file the coordinator sent into backend/ (it is not one of WP6's files)"
    return [l.strip() for l in LOCK.read_text().splitlines() if l.strip() and not l.startswith("#")]


def test_every_lock_entry_is_an_exact_pin_and_the_projects_own_packages_are_not_in_it():
    names = []
    for l in lock_lines():
        assert re.fullmatch(r"[A-Za-z0-9_.-]+==[0-9][A-Za-z0-9_.+!-]*", l), l
        names.append(l.split("==")[0].lower())
    assert "aspm" not in names and "aspm-api" not in names
    assert "weasyprint" not in names, "the lock file does not cover it: requirements-pdf.txt does"
    for needed in ("fastapi", "uvicorn", "sqlalchemy", "alembic", "psycopg", "argon2-cffi", "pyotp", "cryptography", "pyyaml", "typer"):
        assert needed in names, needed
    assert "psycopg-binary" not in names, "then libpq must be installed in the image (it is: libpq5)"


def test_pdf_pin_is_exact():
    lines = [l.strip() for l in (ROOT / "deploy/api/requirements-pdf.txt").read_text().splitlines() if l.strip() and not l.startswith("#")]
    assert any(re.fullmatch(r"weasyprint==[0-9][0-9.]*", l) for l in lines), lines
    assert all("==" in l for l in lines)


DOCKERFILE = (ROOT / "deploy/api/Dockerfile.api").read_text()


def test_dockerfile_installs_the_lock_first_then_the_project_without_resolving():
    lock_at = DOCKERFILE.index("pip install --no-cache-dir -r /opt/aspm-pins/requirements.lock.txt")
    pdf_at = DOCKERFILE.index("-r /opt/aspm-pins/requirements-pdf.txt")
    proj_at = DOCKERFILE.index("pip install --no-cache-dir --no-deps -e /src -e /src/backend")
    assert lock_at < pdf_at < proj_at
    assert DOCKERFILE.count("&& pip check") == 2 and "pip install --no-cache-dir -r" in DOCKERFILE
    assert "COPY backend/requirements.lock.txt" in DOCKERFILE and "COPY deploy/api/requirements-pdf.txt" in DOCKERFILE
    assert not re.search(r"pip install[^\n]*backend\[", DOCKERFILE), "no unpinned extras"


def test_dockerfile_is_self_contained_and_has_what_the_libraries_need():
    assert re.search(r"^FROM \$\{PYTHON_IMAGE\}$", DOCKERFILE, re.M) and "ARG PYTHON_IMAGE=python:3.12-slim" in DOCKERFILE
    assert "BASE_IMAGE" not in DOCKERFILE, "no longer built on the orchestrator image"
    for pkg in ("libpango-1.0-0", "libpangoft2-1.0-0", "libharfbuzz-subset0", "libpq5", "postgresql-client", "fonts-dejavu-core"):
        assert pkg in DOCKERFILE, pkg
    for f in ("entrypoint.sh", "migrate.sh", "maintenance.sh"):
        assert f"COPY deploy/api/{f} " in DOCKERFILE
    assert "aspm-api-maintenance" in DOCKERFILE and "chmod 755" in DOCKERFILE


def test_build_context_allow_list_matches_every_copy_in_the_dockerfile():
    ignore = (ROOT / "deploy/api/Dockerfile.api.dockerignore").read_text().splitlines()
    allowed = {l[1:] for l in ignore if l.startswith("!")}
    assert ignore[0].startswith("#") and "*" in ignore
    for m in re.finditer(r"^COPY (?:--\S+ )*(\S+(?: \S+)*) \S+$", DOCKERFILE, re.M):
        for src in m.group(1).split():
            top = src.rstrip("/").removeprefix("./")
            assert top in allowed or any(top == a or top.startswith(a + "/") for a in allowed), f"COPY {src} is not allowed by the dockerignore"
    for forbidden in ("secrets", "deploy/web-secrets", ".env", "backups", "tests"):
        assert forbidden not in allowed


def test_compose_builds_the_api_from_the_python_image_and_defaults_the_proxy_to_the_validated_caddy():
    api = (ROOT / "compose/api.yml").read_text()
    assert "PYTHON_IMAGE: ${ASPM_API_PYTHON_IMAGE:-python:3.12-slim}" in api and "BASE_IMAGE" not in api
    assert "${ASPM_PROXY_IMAGE:-caddy:2.9.1-alpine}" in (ROOT / "compose/proxy.yml").read_text()


# ---- aspm-web pin-images / verify-pdf -----------------------------------------------------------------------------------------------------------------

@pytest.fixture()
def shim(tmp_path):
    """A fake docker that records its arguments and answers pull / image inspect / run."""
    d = tmp_path / "bin"
    d.mkdir()
    log = tmp_path / "docker.log"
    sh = d / "docker"
    sh.write_text(f"""#!/bin/sh
echo "$*" >> {log}
case "$1" in
  pull) exit "${{SHIM_PULL_FAIL:-0}}" ;;
  image) [ "$2" = inspect ] || exit 1
         if [ -n "$SHIM_NO_IMAGE" ]; then exit 1; fi
         case "$*" in *RepoDigests*) [ -n "$SHIM_NO_DIGEST" ] && {{ echo "<no value>"; exit 0; }}; echo "${{3#--format}}" >/dev/null; echo "$4@{DIGEST}" | sed 's/:[^@:]*@/@/';; esac ;;
  run) cat >/dev/null; echo "verify-pdf: ok, 12345 bytes. shim"; exit "${{SHIM_RUN_RC:-0}}" ;;
  *) exit 0 ;;
esac
""")
    sh.chmod(0o755)
    return {"PATH": f"{d}:{os.environ['PATH']}"}, log


def test_pin_images_writes_digests_to_web_env_and_keeps_the_mode(initialised, shim):
    env, log = shim
    r = run_web(initialised, "pin-images", env=env)
    web = (initialised / "deploy/web-secrets/web.env")
    t = web.read_text()
    assert f"ASPM_PROXY_IMAGE=caddy:2.9.1-alpine@{DIGEST}" in t
    assert f"ASPM_API_PYTHON_IMAGE=python:3.12-slim@{DIGEST}" in t
    assert f"ASPM_IDENTITY_DB_IMAGE=postgres:16-alpine@{DIGEST}" in t
    assert stat.S_IMODE(web.stat().st_mode) == 0o600
    assert t.count("ASPM_PROXY_IMAGE=") == 1 and "#ASPM_PROXY_IMAGE" not in t, "the commented knob is replaced, not duplicated"
    pulls = [l for l in log.read_text().splitlines() if l.startswith("pull")]
    assert len(pulls) == 3
    assert "ASPM_WEB_HOSTNAME=aspm.internal" in t, "other settings survive"


def test_pin_images_is_repeatable_and_repins_the_same_tag(initialised, shim):
    env, log = shim
    run_web(initialised, "pin-images", env=env)
    log.write_text("")
    run_web(initialised, "pin-images", env=env)
    pulls = [l for l in log.read_text().splitlines() if l.startswith("pull")]
    assert pulls == ["pull -q caddy:2.9.1-alpine", "pull -q python:3.12-slim", "pull -q postgres:16-alpine"], pulls
    assert (initialised / "deploy/web-secrets/web.env").read_text().count("@sha256:") == 3


def test_pin_images_uses_the_dependency_track_database_image_when_it_is_the_default(initialised, shim):
    env, log = shim
    env_file = initialised / ".env"
    env_file.write_text(env_file.read_text().replace("DT_POSTGRES_IMAGE='postgres:16-alpine'", "DT_POSTGRES_IMAGE='postgres:16.4-alpine'"))
    run_web(initialised, "pin-images", env=env)
    assert f"ASPM_IDENTITY_DB_IMAGE=postgres:16.4-alpine@{DIGEST}" in (initialised / "deploy/web-secrets/web.env").read_text()


def test_pin_images_fails_without_writing_when_a_pull_fails(initialised, shim):
    env, _ = shim
    before = (initialised / "deploy/web-secrets/web.env").read_text()
    r = run_web(initialised, "pin-images", env={**env, "SHIM_PULL_FAIL": "1"}, check=False)
    assert r.returncode != 0 and "cannot pull" in r.stderr
    assert (initialised / "deploy/web-secrets/web.env").read_text() == before


def test_check_env_warns_until_pinned_and_rejects_a_malformed_digest(initialised, shim):
    env, _ = shim
    out = run_web(initialised, "check-env", check=False).stdout
    assert "WARN  PIN" in out and "ASPM_PROXY_IMAGE" in out
    run_web(initialised, "pin-images", env=env)
    out = run_web(initialised, "check-env", check=False).stdout
    assert "WARN  PIN" not in out
    web = initialised / "deploy/web-secrets/web.env"
    web.write_text(web.read_text().replace(f"ASPM_PROXY_IMAGE=caddy:2.9.1-alpine@{DIGEST}", "ASPM_PROXY_IMAGE=caddy@sha256:short"))
    assert "FAIL  FORMAT  ASPM_PROXY_IMAGE" in run_web(initialised, "check-env", check=False).stdout


def test_verify_pdf_runs_the_script_inside_the_built_image_locked_down(initialised, shim):
    env, log = shim
    r = run_web(initialised, "verify-pdf", "--freeze", env=env)
    run_line = [l for l in log.read_text().splitlines() if l.startswith("run")][0]
    assert "aspm-api:1.0.0" in run_line
    for flag in ("--rm", "--read-only", "--cap-drop ALL", "--network none", "--entrypoint python"):
        assert flag in run_line, flag
    assert run_line.endswith("- --freeze") and "-v " not in run_line and "docker.sock" not in run_line
    assert "verify-pdf: ok" in r.stdout


def test_verify_pdf_needs_the_image_and_propagates_failure(initialised, shim):
    env, _ = shim
    r = run_web(initialised, "verify-pdf", env={**env, "SHIM_NO_IMAGE": "1"}, check=False)
    assert r.returncode != 0 and "run aspm-web build first" in r.stderr
    r = run_web(initialised, "verify-pdf", env={**env, "SHIM_RUN_RC": "2"}, check=False)
    assert r.returncode == 2


def test_build_ends_with_the_pdf_check():
    text = (ROOT / "deploy/bin/aspm-web").read_text()
    body = text[text.index("cmd_build() {"):]
    body = body[:body.index("\n}\n")]
    assert body.index("dc build api") < body.index("cmd_verify_pdf")


def test_verify_pdf_script_reports_a_missing_weasyprint_plainly():
    r = subprocess.run(["python3", "-I", str(ROOT / "deploy/api/verify_pdf.py")], capture_output=True, text=True, env={"PATH": os.environ["PATH"], "MPLBACKEND": "Agg"})
    try:
        import weasyprint  # noqa: F401
        pytest.skip("WeasyPrint is installed here: the failure path cannot be exercised")
    except Exception:
        pass
    assert r.returncode == 2 and "WeasyPrint is not usable" in r.stderr


def test_verify_pdf_script_renders_with_a_stand_in_weasyprint(tmp_path):
    """The script's own logic (chart, HTML, PDF check, version line, --freeze) with a tiny fake `weasyprint` module."""
    (tmp_path / "weasyprint.py").write_text("class HTML:\n    def __init__(self, string=None): self.s = string\n    def write_pdf(self): return b'%PDF-1.7\\n' + b'x' * 5000 + self.s.encode()\n")
    r = subprocess.run(["python3", str(ROOT / "deploy/api/verify_pdf.py"), "--freeze"], capture_output=True, text=True,
                       env={"PATH": os.environ["PATH"], "PYTHONPATH": str(tmp_path), "MPLBACKEND": "Agg", "MPLCONFIGDIR": str(tmp_path)})
    try:
        import matplotlib  # noqa: F401
    except ImportError:
        pytest.skip("matplotlib not installed")
    assert r.returncode == 0, r.stderr
    assert r.stdout.startswith("verify-pdf: ok,") and "matplotlib" in r.stdout
