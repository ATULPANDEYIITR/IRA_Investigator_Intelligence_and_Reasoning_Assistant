FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    IRA_HOST=0.0.0.0 \
    IRA_PORT=8000 \
    IRA_DB_PATH=/app/data/ira.sqlite3

WORKDIR /app
COPY pyproject.toml README.md ./
COPY ira ./ira

RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 ira \
    && mkdir -p /app/data \
    && chown -R ira:ira /app/data

USER ira
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "ira.api:app", "--host", "0.0.0.0", "--port", "8000"]
