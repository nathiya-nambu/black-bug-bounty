FROM python:3.12.7-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    SEMGREP_SEND_METRICS=off

WORKDIR /app

# Runtime libs for PostgreSQL, health checks, and git-aware secret/SAST scanners
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    curl \
    ca-certificates \
    git \
    && rm -rf /var/lib/apt/lists/*

# Install pinned Gitleaks v8.30.1 static binary (SHA-256 verified on amd64)
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_AMD64_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
RUN ARCH="$(dpkg --print-architecture)" \
    && if [ "$ARCH" = "amd64" ]; then GL_ARCH="x64"; else GL_ARCH="$ARCH"; fi \
    && curl -sSfL --retry 3 "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz" -o /tmp/gitleaks.tar.gz \
    && if [ "$ARCH" = "amd64" ]; then echo "${GITLEAKS_AMD64_SHA256}  /tmp/gitleaks.tar.gz" | sha256sum -c -; fi \
    && tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks \
    && chmod 0755 /usr/local/bin/gitleaks \
    && rm -f /tmp/gitleaks.tar.gz

# Install pinned Trivy v0.77.0 static binary
ARG TRIVY_VERSION=0.77.0
RUN ARCH="$(dpkg --print-architecture)" \
    && if [ "$ARCH" = "amd64" ]; then TV_ARCH="Linux-64bit"; else TV_ARCH="Linux-ARM64"; fi \
    && curl -sSfL --retry 3 "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${TV_ARCH}.tar.gz" -o /tmp/trivy.tar.gz \
    && tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy \
    && chmod 0755 /usr/local/bin/trivy \
    && rm -f /tmp/trivy.tar.gz

# Install Semgrep OSS in an isolated virtualenv to avoid Python dependency conflicts
RUN python3 -m venv /opt/semgrep-venv \
    && /opt/semgrep-venv/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/semgrep-venv/bin/pip install --no-cache-dir semgrep \
    && ln -sf /opt/semgrep-venv/bin/semgrep /usr/local/bin/semgrep \
    && chmod -R a+rX /opt/semgrep-venv

# Create non-root user matching Kali host UID/GID 1000
RUN groupadd -g 1000 bbbuser && \
    useradd -u 1000 -g 1000 -m -s /bin/bash bbbuser

# Install backend Python dependencies
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip==24.3.1 && \
    pip install --no-cache-dir -r /app/requirements.txt

# Copy project configuration and application code
COPY pyproject.toml alembic.ini /app/
COPY app /app/app
COPY migrations /app/migrations
COPY tests /app/tests

RUN chown -R bbbuser:bbbuser /app
USER bbbuser

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
