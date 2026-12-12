#!/usr/bin/env bash
# Runs scripts/catalog.py with the host's python3 (3.8+), or in a throw-away container when there is none.
# Usage: scripts/pycat.sh <catalog.py arguments>        (stdlib only: nothing to install)
set -Eeuo pipefail
ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd -P)"
if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null; then
  exec python3 "$ROOT/scripts/catalog.py" "$@"
fi
IMG="${PYTHON_IMAGE:-python:3.12-slim}"
exec docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
  -v "$ROOT:/w" -w /w "$IMG" python scripts/catalog.py "$@"
