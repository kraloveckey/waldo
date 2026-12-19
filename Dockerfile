# syntax=docker/dockerfile:1
# Waldo container image: non-root, read-only friendly, no build tools at runtime.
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
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin waldo \
 && mkdir -p /data /config \
 && chown 10001:10001 /data
COPY --from=build /app/.venv /app/.venv
ENV PATH=/app/.venv/bin:$PATH \
    WALDO_CONFIG_DIR=/config \
    WALDO_DATA_DIR=/data \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 10001:10001
VOLUME ["/data"]
ENTRYPOINT ["waldo", "--log-format", "json"]
CMD ["run"]
