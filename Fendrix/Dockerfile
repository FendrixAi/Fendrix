# ─────────────────────────────────────────────
# Stage 1: Builder
# Install dependencies in isolated layer
# ─────────────────────────────────────────────
FROM python:3.11-slim AS builder

WORKDIR /build

# Install build tools
RUN pip install --no-cache-dir build wheel

# Copy project files
COPY pyproject.toml README.md ./
COPY prompt_shield/ ./prompt_shield/

# Build wheel
RUN python -m build --wheel --outdir /dist


# ─────────────────────────────────────────────
# Stage 2: Runtime
# Minimal image — only what's needed to run
# ─────────────────────────────────────────────
FROM python:3.11-slim AS runtime

# Security: run as non-root user
RUN groupadd -r fendrix && useradd -r -g fendrix fendrix

WORKDIR /app

# Install runtime dependencies
RUN pip install --no-cache-dir fastapi uvicorn

# Copy built wheel from builder
COPY --from=builder /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm /tmp/*.whl

# Switch to non-root
USER fendrix

# Expose API port
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"

# Run
CMD ["uvicorn", "prompt_shield.api:app", \
     "--host", "0.0.0.0", \
     "--port", "8000", \
     "--workers", "4", \
     "--log-level", "info"]
