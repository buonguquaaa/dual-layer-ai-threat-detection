# syntax=docker/dockerfile:1.7
# Backend: FastAPI + Engine A (Suricata + RF bundle) + Engine B (CRS rules + ONNX ensemble)
FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

# Suricata (native mode for /analyze-pcap) + curl for the healthcheck.
RUN apt-get update \
 && apt-get install -y --no-install-recommends suricata suricata-update curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && (suricata-update --no-test --no-reload >/dev/null 2>&1 || echo "suricata-update skipped (offline build)")

WORKDIR /app
COPY requirements.txt ./
RUN pip install -r requirements.txt \
 && pip install torch --index-url https://download.pytorch.org/whl/cpu \
 && pip install pytest pytest-asyncio fakeredis

COPY . .
RUN useradd --create-home --uid 10001 tdp \
 && mkdir -p /app/data /app/models/web \
 && chown -R tdp:tdp /app /var/log/suricata 2>/dev/null || chown -R tdp:tdp /app
USER tdp

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=40s --retries=5 CMD curl -fsS http://localhost:8000/health || exit 1
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips='*'"]
