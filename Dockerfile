FROM python:3.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000 \
    MUHAIMINX_DB_PATH=/app/data/muhaiminx.db \
    MUHAIMINX_UPLOADS_DIR=/app/data/uploads

# Create non-root runtime user and writable data directory
RUN addgroup --system muhaiminx && adduser --system --ingroup muhaiminx muhaiminx \
    && mkdir -p /app/data/uploads && chown -R muhaiminx:muhaiminx /app/data

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml ./
COPY muhaiminx ./muhaiminx
COPY backend ./backend
COPY web ./web
COPY mobile ./mobile

USER muhaiminx

EXPOSE 8000

HEALTHCHECK --interval=20s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8000\")}/health')"

# Single worker keeps in-memory SSE NotificationHub and SQLite hash-chain lock consistent.
CMD ["sh", "-c", "uvicorn backend.server:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1"]
