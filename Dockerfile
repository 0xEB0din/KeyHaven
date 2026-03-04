FROM python:3.12-slim AS base

RUN groupadd --gid 1000 keyhaven && \
    useradd --uid 1000 --gid keyhaven --shell /bin/bash --create-home keyhaven

WORKDIR /app

COPY pyproject.toml ./
RUN pip install --no-cache-dir . 2>/dev/null || true

COPY . .
RUN pip install --no-cache-dir .

USER keyhaven

ENV KEYHAVEN_VAULT_PATH=/app/data/keyhaven.vault.db \
    KEYHAVEN_AUDIT_DB_PATH=/app/data/keyhaven.audit.db

VOLUME ["/app/data"]

ENTRYPOINT ["keyhaven"]
CMD ["--help"]
