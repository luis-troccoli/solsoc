# SolSOC — AI-powered SOC alert triage
# https://github.com/luis-troccoli/solsoc

FROM python:3.12-slim

# Metadata
LABEL maintainer="Luis Troccoli <ltrocc@gmail.com>"
LABEL description="SolSOC — AI-powered SOC alert triage CLI and API"

# Environment
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install SolSOC with all extras
COPY pyproject.toml ./
COPY solsoc/ ./solsoc/
COPY README.md ./

RUN pip install --upgrade pip && \
    pip install -e ".[api,sentinel]"

# Create data directory for SQLite and config
RUN mkdir -p /data/.solsoc
ENV SOLSOC_DB_PATH=/data/solsoc.db

# Default: run the REST API
# Override CMD in docker-compose for watch mode
EXPOSE 8080

CMD ["python", "-m", "solsoc", "serve", "--host", "0.0.0.0", "--port", "8080"]
