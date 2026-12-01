# syntax=docker/dockerfile:1
#
# PRISM container image.
#
#   docker build -t prism .                 # runtime image
#   docker build --target test -t prism-test .   # runs the test suite during build
#   docker run --rm -p 8000:8000 prism      # dashboard on http://localhost:8000
#
# Multi-arch: python:3.12-slim is published for amd64 and arm64, so the same
# Dockerfile builds on Intel/AMD Linux, Windows (WSL2) and Apple Silicon.

ARG PYTHON_VERSION=3.12

# ---------------------------------------------------------------------------
# builder: resolve and build wheels once, so the runtime stage has no compiler
# and no pip cache.
# ---------------------------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY prism ./prism

RUN pip wheel --wheel-dir /wheels .

# ---------------------------------------------------------------------------
# test: the same code plus dev dependencies; the build fails if any test fails.
# ---------------------------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim AS test

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PRISM_DB=/tmp/prism-test.db

WORKDIR /src
COPY --from=builder /wheels /wheels
RUN pip install /wheels/*.whl "pytest>=8.0" "pytest-asyncio>=0.23"
COPY pyproject.toml ./
COPY tests ./tests
# run against the installed package, not the source tree, to prove the wheel is complete
RUN pytest -q -p no:cacheprovider && prism evaluate && prism evaluate --adversarial

# ---------------------------------------------------------------------------
# runtime
# ---------------------------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim AS runtime

LABEL org.opencontainers.image.title="PRISM" \
      org.opencontainers.image.description="LLM-enriched security alert triage pipeline with prompt-injection defence" \
      org.opencontainers.image.source="https://github.com/Mangesh-Bhattacharya/prism-alert-pipeline" \
      org.opencontainers.image.licenses="MIT"

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PRISM_HOST=0.0.0.0 \
    PRISM_PORT=8000 \
    PRISM_DB=/data/prism.db

COPY --from=builder /wheels /wheels
RUN pip install /wheels/*.whl && rm -rf /wheels

# unprivileged user; /data holds the SQLite database
RUN useradd --system --uid 10001 --home-dir /app --create-home prism \
    && mkdir -p /data && chown prism:prism /data
WORKDIR /app
USER prism
VOLUME ["/data"]

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os,urllib.request,sys; sys.exit(0 if urllib.request.urlopen(f\"http://127.0.0.1:{os.environ.get('PRISM_PORT','8000')}/api/health\", timeout=4).status == 200 else 1)"]

CMD ["prism", "serve"]
