# ── NIGHTWATCH WAF — Dockerfile ──────────────────────────────────
# Multi-stage build keeps the final image small.
# Stage 1: install dependencies
# Stage 2: copy app + run with Gunicorn

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS builder

WORKDIR /app

# Install build deps (needed for LightGBM, XGBoost)
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc g++ libgomp1 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements*.txt ./
ARG NIGHTWATCH_PROFILE=full
RUN pip install --upgrade pip && \
    case "$NIGHTWATCH_PROFILE" in \
        rules) pip install --no-cache-dir -r requirements-runtime.txt ;; \
        full) pip install --no-cache-dir -r requirements.txt ;; \
        *) exit 1 ;; \
    esac && pip check && python -m pip uninstall -y pip

# ── Final stage ───────────────────────────────────────────────────
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

WORKDIR /app

# Remove the base installer before copying the checked dependencies.
ARG NIGHTWATCH_PROFILE=full
LABEL io.nightwatch.profile=$NIGHTWATCH_PROFILE
RUN python -m pip uninstall -y pip && \
    if [ "$NIGHTWATCH_PROFILE" = full ]; then \
        apt-get update && apt-get install -y --no-install-recommends libgomp1 \
        && rm -rf /var/lib/apt/lists/*; \
    fi

COPY --from=builder /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin

# Copy application code
COPY . .

# Create directory for SQLite database volume
RUN mkdir -p /app/data

# Non-root user for security
RUN useradd -m -u 1000 nightwatch && chown -R nightwatch:nightwatch /app
USER nightwatch

EXPOSE 8000

# Keep in-memory rate limits and runtime counters consistent in the lab.
CMD ["gunicorn", \
     "--workers", "1", \
     "--worker-class", "sync", \
     "--bind", "0.0.0.0:8000", \
     "--timeout", "60", \
     "--access-logfile", "-", \
     "--access-logformat", "%(m)s %(s)s %(D)s", \
     "--error-logfile", "-", \
     "--log-level", "info", \
     "app:create_app()"]
