# PRISM backend: FastAPI + WebSocket API, dashboard, and SQLite store.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY pyproject.toml README.md ./
COPY prism ./prism
RUN pip install .

# the dashboard is served from /app/web (prism/api/app.py resolves it from the source tree)
COPY web ./web

RUN useradd --create-home --uid 10001 prism \
 && mkdir -p /app/data && chown prism:prism /app/data
USER prism

ENV PRISM_HOST=0.0.0.0 \
    PRISM_DB=/app/data/prism.db \
    PRISM_PROVIDER=heuristic

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os,urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/api/health', timeout=4)"

# --proxy-headers so the per-client rate limit sees the real client, not the host's proxy
CMD ["sh", "-c", "exec python -m uvicorn prism.api.app:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*' --log-level warning --no-access-log"]
