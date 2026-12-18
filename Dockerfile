FROM node:22-bookworm-slim AS frontend
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --gid 10001 origintrace \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin origintrace

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/
COPY docker/healthcheck.py ./docker/healthcheck.py
RUN pip install .

COPY --from=frontend /build/frontend/dist /app/frontend-dist

RUN mkdir -p /data /data/keys \
    && chown -R 10001:10001 /data

VOLUME /data

ENV ORIGINTRACE_ENV=production \
    ORIGINTRACE_FRONTEND_DIR=/app/frontend-dist \
    DATABASE_URL=sqlite:////data/origintrace.db \
    SIGNING_KEY_PATH=/data/keys/signing_key.pem \
    ORIGINTRACE_ALLOW_REMOTE=true

USER 10001
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "/app/docker/healthcheck.py"]

CMD ["python", "-m", "origintrace.serve", "--host", "0.0.0.0", "--port", "8000"]
