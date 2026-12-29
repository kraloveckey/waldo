# syntax=docker/dockerfile:1
# Waldo container image: non-root, read-only friendly, no build tools at runtime (ADR-082).
# For production, pin the base images by digest (python:3.13-slim@sha256:...).

FROM ghcr.io/astral-sh/uv:0.11.32 AS uv

FROM python:3.13-slim AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
WORKDIR /app
# Dependencies first (cached layer), then the project itself.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
# the example configs go into the package (waldo config init); your own config never does
COPY config/*.example.yaml ./config/
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.13-slim
# ssh: the Wazuh tunnel (ADR-061); git and gitleaks: leaked secrets (ADR-063). gitleaks is checked
# against the release's own checksums. syft (SBOMs) is not included: mount SBOM files instead.
ARG GITLEAKS_VERSION=8.30.1
ARG TARGETARCH
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client git ca-certificates curl \
 && case "${TARGETARCH:-amd64}" in amd64) arch=x64 ;; arm64) arch=arm64 ;; *) echo "no gitleaks for ${TARGETARCH}" >&2; exit 1 ;; esac \
 && file="gitleaks_${GITLEAKS_VERSION}_linux_${arch}.tar.gz" \
 && base="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}" \
 && curl -fsSL -o "/tmp/${file}" "${base}/${file}" \
 && curl -fsSL -o /tmp/sums.txt "${base}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" \
 && (cd /tmp && grep " ${file}\$" sums.txt | sha256sum -c -) \
 && tar -xzf "/tmp/${file}" -C /usr/local/bin gitleaks \
 && apt-get purge -y curl && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/* /tmp/*
# a real user with a home: ssh needs a passwd entry and a HOME
RUN useradd --system --uid 10001 --create-home --home-dir /home/waldo --shell /usr/sbin/nologin waldo \
 && mkdir -p /data /config \
 && chown 10001:10001 /data
COPY --from=build /app/.venv /app/.venv
ENV PATH=/app/.venv/bin:$PATH \
    HOME=/home/waldo \
    WALDO_CONTAINER=1 \
    WALDO_CONFIG_DIR=/config \
    WALDO_DATA_DIR=/data \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 10001:10001
VOLUME ["/data"]
ENTRYPOINT ["waldo", "--log-format", "json"]
CMD ["run"]
