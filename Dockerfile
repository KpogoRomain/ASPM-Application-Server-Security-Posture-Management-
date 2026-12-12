# ASPM orchestrator image: Python app + docker CLI/compose plugin (it starts scanner containers
# through the host's Docker socket) + the libraries WeasyPrint needs for PDF reports.
ARG PYTHON_IMAGE=python:3.12-slim
ARG DOCKER_CLI_IMAGE=docker:28-cli
FROM ${DOCKER_CLI_IMAGE} AS dockercli

FROM ${PYTHON_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends \
      libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core tzdata ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=dockercli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
# Fail the build early, with a clear message, if the compose plugin is not where we expect it.
RUN docker --version && docker compose version

WORKDIR /src
COPY pyproject.toml README.md ./
COPY aspm ./aspm
RUN pip install --no-cache-dir ".[gvm,report]"

# helper scripts used by setup.sh / docs (smoke test, probes, GVM socket override)
COPY diagnostics /opt/aspm/diagnostics
COPY deploy/greenbone/make_override.py /opt/aspm/make_override.py
COPY scripts/catalog.py /opt/aspm/catalog.py
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# config/, tools/, templates/ and secrets/ are mounted at /app by docker-compose.yml
WORKDIR /app
ENV ASPM_CONFIG=/app/config/aspm.yml PYTHONUNBUFFERED=1
ENTRYPOINT ["/entrypoint.sh"]
CMD ["aspm", "daemon"]
