FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    REDTEAM_HOST=0.0.0.0 \
    REDTEAM_PORT=8000 \
    REDTEAM_DB_PATH=/app/data/redteam.db \
    REDTEAM_SCOPE_PATH=/app/data/authorized_scope.yaml \
    REDTEAM_REPORT_DIR=/app/reports \
    REDTEAM_MEMORY_PATH=/app/data/memory.json

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml README.md LICENSE NOTICE /app/
COPY redteam /app/redteam
COPY fsociety /app/fsociety
COPY main.py /app/main.py

RUN pip install --upgrade pip \
    && pip install ".[redteam,platform]" \
    && useradd --create-home --uid 10001 fsociety \
    && mkdir -p /app/data /app/reports /app/redteam/vector_db \
    && chown -R fsociety:fsociety /app

USER fsociety

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"

CMD ["python", "-m", "redteam.api.server"]
