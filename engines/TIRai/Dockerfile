FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1 \
    GARAK_OFFLINE=1 \
    PROMPTFOO_DISABLE_TELEMETRY=1 \
    PROMPTFOO_DISABLE_UPDATE=1 \
    PROMPTFOO_DISABLE_REMOTE_GENERATION=true \
    PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true

COPY pyproject.toml alembic.ini README.md /app/
COPY migrations /app/migrations
COPY schemas /app/schemas
COPY src /app/src

RUN pip install --no-cache-dir ".[security,api,reporting]" && \
    useradd --create-home --shell /bin/bash tirai && \
    mkdir -p /app/.tirai && chown -R tirai:tirai /app/.tirai

USER tirai
EXPOSE 8080
CMD ["sh", "-c", "alembic upgrade head && tirai serve --host 0.0.0.0 --port 8080 --allow-remote"]
