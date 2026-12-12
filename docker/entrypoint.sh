#!/bin/sh
# Starts the scheduler only when it can work; any other command (aspm doctor, bootstrap, ...) runs as is.
set -e
if [ "$1" = "aspm" ] && [ "$2" = "daemon" ]; then
  while [ -z "${DOJO_TOKEN:-}" ] || [ ! -f "${ASPM_CONFIG:-/app/config/aspm.yml}" ]; do
    echo "ASPM is waiting: DOJO_TOKEN is empty or config/aspm.yml is missing."
    echo "Run ./setup.sh (it creates both), then: docker compose up -d orchestrator"
    sleep 60
  done
fi
exec "$@"
