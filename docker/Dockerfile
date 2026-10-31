# -----------------------------------------------------------------------------
# Zelythion — Multi-stage hardened Dockerfile
# -----------------------------------------------------------------------------

FROM python:3.12-slim-bookworm AS builder

WORKDIR /build

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy packaging configuration and source
COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/

# Build wheels
RUN pip install --no-cache-dir --upgrade build && \
    python -m build --wheel --outdir /build/dist

# -----------------------------------------------------------------------------
# Final Minimal Runtime Stage
# -----------------------------------------------------------------------------
FROM python:3.12-slim-bookworm AS runtime

LABEL maintainer="Manav Gupta <manavgupta0808@gmail.com>" \
      description="Zelythion Security Scanner — Hardened Container"

# Security hardening: Create non-root user and group
RUN groupadd -g 10001 zelythion && \
    useradd -u 10001 -g zelythion -m -s /bin/false zelythion

WORKDIR /app

# Install package from builder wheel
COPY --from=builder /build/dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && \
    rm -rf /tmp/*.whl

# Create reports directory with non-root ownership
RUN mkdir -p /app/reports && chown -R zelythion:zelythion /app

# Switch to unprivileged user
USER zelythion

ENTRYPOINT ["zelythion"]
CMD ["--help"]
