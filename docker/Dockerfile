# syntax=docker/dockerfile:1.7

ARG PYTHON_VERSION=3.11

FROM python:${PYTHON_VERSION}-slim-bookworm AS python-base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SCANNER_REPO_ROOT=/app \
    SCANNER_RESULTS_ROOT=/data/results \
    SCANNER_CONFIG_DIR=/app/config \
    SCANNER_TOOLS_DIR=/opt/scanner/tools/bin \
    SCANNER_CAPA_RULES_DIR=/opt/scanner/capa-rules \
    SCANNER_PYTHON=/usr/local/bin/python \
    PATH=/opt/scanner/tools/bin:/usr/local/bin:/usr/bin:/bin

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
      bash \
      ca-certificates \
      curl \
      file \
      git \
      openssl \
      tar \
      unzip \
      xz-utils \
      zip \
      zsh \
    && rm -rf /var/lib/apt/lists/*

ENV PIP_DEFAULT_TIMEOUT=180 \
    PIP_RETRIES=10

WORKDIR /app

COPY packages/scanner-core packages/scanner-core
COPY mcp-server mcp-server
COPY apps/scanner-api apps/scanner-api
COPY apps/scanner-worker apps/scanner-worker
COPY rules rules
COPY .agents .agents
COPY .codex .codex
COPY config config
COPY docker/config config

RUN python -m pip install \
      -e packages/scanner-core \
      -e mcp-server \
      -e apps/scanner-api \
      -e apps/scanner-worker \
    && mkdir -p /data/results /tmp/scanner-platform "${SCANNER_TOOLS_DIR}"

FROM python-base AS api

EXPOSE 8001

CMD ["python", "-m", "uvicorn", "scanner_api.main:app", "--host", "0.0.0.0", "--port", "8001"]

FROM python-base AS worker

ARG GITLEAKS_VERSION=8.30.1
ARG TRUFFLEHOG_VERSION=3.88.23
ARG PAYLOAD_DUMPER_GO_VERSION=1.3.0
ARG JADX_VERSION=1.5.1
ARG APKTOOL_VERSION=2.10.0
ARG SYFT_VERSION=v1.27.1
ARG GRYPE_VERSION=v0.96.0
ARG CAPA_RULES_VERSION=v9.4.0

COPY docker/vendor-tools /tmp/vendor-tools
COPY docker/install-worker-system-deps.sh /tmp/install-worker-system-deps.sh
COPY docker/install-worker-tools.sh /tmp/install-worker-tools.sh

RUN bash /tmp/install-worker-system-deps.sh \
    && rm -f /tmp/install-worker-system-deps.sh

RUN bash /tmp/install-worker-tools.sh \
    && rm -f /tmp/install-worker-tools.sh

CMD ["celery", "-A", "scanner_worker.tasks:celery_app", "worker", "--loglevel=info", "--concurrency=1"]
