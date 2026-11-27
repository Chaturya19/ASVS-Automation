# Multi-stage Dockerfile for the CYBER-64 Application Security Verification Platform.
# A single image serves both runtime roles (mission-control backend and the
# target microservice workload); the role is selected by the container command.

FROM python:3.11-slim AS builder

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

FROM python:3.11-slim AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH=/home/appuser/.local/bin:$PATH

# Dedicated non-root runtime identity (matches k8s securityContext runAsUser 10001)
RUN groupadd -g 10001 appuser && \
    useradd -u 10001 -g appuser -s /usr/sbin/nologin -M appuser

WORKDIR /app

COPY --from=builder /root/.local /home/appuser/.local
COPY . /app

# Writable runtime storage: evidence vault, recovery checkpoints, SQLite data, reports
RUN mkdir -p /app/evidence /app/recovery/checkpoints /app/data /app/reports && \
    chown -R appuser:appuser /app /home/appuser

USER appuser

EXPOSE 8000 8001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4).status == 200 else 1)"

# No ENTRYPOINT: docker-compose and Kubernetes override the command per role.
CMD ["python", "run.py", "--dashboard", "--port", "8000"]
