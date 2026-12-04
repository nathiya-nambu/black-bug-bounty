FROM python:3.12.7-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

# Install minimal runtime OS libs needed for PostgreSQL & health checks
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user matching Kali host UID/GID 1000
RUN groupadd -g 1000 bbbuser && \
    useradd -u 1000 -g 1000 -m -s /bin/bash bbbuser

# Install Python dependencies first for layer caching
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
