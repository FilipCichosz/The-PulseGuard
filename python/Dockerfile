# syntax=docker/dockerfile:1
# One multi-stage file, one image per service (build with --target generator|detector|api).
# Build context: repository root.
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
# Pick up Debian security fixes newer than the base image (Trivy flagged glibc/openssl/zstd otherwise).
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
RUN groupadd --system --gid 10001 app && useradd --system --uid 10001 --gid app --no-create-home app
COPY python/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY python/pulseguard ./pulseguard
COPY data ./data

# Train the baseline model at build time on deterministic synthetic traffic (no data leaves the machine).
FROM base AS trainer
RUN python -m pulseguard.detect.train --hours 2 --out /app/models/pulseguard_model.joblib

FROM base AS generator
USER 10001
ENTRYPOINT ["python", "-m", "pulseguard.gen"]
CMD ["live"]

FROM base AS detector
COPY --from=trainer /app/models /app/models
ENV MODEL_PATH=/app/models/pulseguard_model.joblib
USER 10001
EXPOSE 8081
CMD ["python", "-m", "pulseguard.detect.service"]

FROM base AS api
ENV MITRE_KB=/app/data/mitre_kb.json
USER 10001
EXPOSE 8000
CMD ["uvicorn", "pulseguard.api.app:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
