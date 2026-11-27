"""
CYBER-64: Observability Primitives
Software Modelling & DevOps Specialization

Provides:
  1. Structured logging (JSON in production, human-readable text otherwise)
     with request correlation fields.
  2. A dependency-free thread-safe metrics registry rendered in
     Prometheus text exposition format for scraping.
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timezone
from typing import Dict, Optional

from core.config import Settings

_LOGGING_CONFIGURED = False

# Extra attributes propagated from `logger.*(..., extra={...})` into JSON logs.
_LOG_EXTRA_FIELDS = (
    "component",
    "request_id",
    "method",
    "path",
    "status_code",
    "duration_ms",
    "client_ip",
    "event",
)


class JsonLogFormatter(logging.Formatter):
    """Renders log records as single-line JSON documents."""

    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for field_name in _LOG_EXTRA_FIELDS:
            value = getattr(record, field_name, None)
            if value is not None:
                payload[field_name] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


class TextLogFormatter(logging.Formatter):
    """Human-readable format with optional request correlation."""

    default_format = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"

    def format(self, record: logging.LogRecord) -> str:
        base = super().format(record)
        request_id = getattr(record, "request_id", None)
        if request_id:
            base = f"{base} [request_id={request_id}]"
        return base


def configure_logging(settings: Settings) -> None:
    """Idempotently configures the root logger for the platform."""
    global _LOGGING_CONFIGURED
    level = getattr(logging, settings.log_level, logging.INFO)

    if _LOGGING_CONFIGURED:
        logging.getLogger().setLevel(level)
        return

    handler = logging.StreamHandler()
    if settings.log_format == "json":
        handler.setFormatter(JsonLogFormatter())
    else:
        handler.setFormatter(TextLogFormatter(TextLogFormatter.default_format))

    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level)

    # Uvicorn access logs are replaced by our structured request middleware.
    logging.getLogger("uvicorn.access").disabled = True
    logging.getLogger("uvicorn.access").propagate = False
    logging.getLogger("uvicorn.error").setLevel(max(level, logging.INFO))

    _LOGGING_CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

class MetricsRegistry:
    """Thread-safe counter/gauge registry with Prometheus text rendering."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: Dict[str, float] = {}
        self._types: Dict[str, str] = {}
        self._help: Dict[str, str] = {}

    @staticmethod
    def _key(name: str, labels: Optional[Dict[str, str]]) -> str:
        if not labels:
            return name
        rendered = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
        return f"{name}{{{rendered}}}"

    def declare(self, name: str, metric_type: str = "counter", help_text: str = "") -> None:
        with self._lock:
            self._types.setdefault(name, metric_type)
            if help_text:
                self._help.setdefault(name, help_text)

    def inc(self, name: str, value: float = 1.0, **labels: str) -> None:
        key = self._key(name, labels or None)
        with self._lock:
            self._types.setdefault(name, "counter")
            self._counters[key] = self._counters.get(key, 0.0) + value

    def set_gauge(self, name: str, value: float, **labels: str) -> None:
        key = self._key(name, labels or None)
        with self._lock:
            self._types.setdefault(name, "gauge")
            self._counters[key] = value

    def render(self) -> str:
        """Renders the registry in Prometheus text exposition format v0.0.4."""
        lines = []
        with self._lock:
            declared = set()
            for key, value in sorted(self._counters.items()):
                base = key.split("{", 1)[0]
                if base not in declared:
                    declared.add(base)
                    m_type = self._types.get(base, "counter")
                    help_text = self._help.get(base)
                    if help_text:
                        lines.append(f"# HELP {base} {help_text}")
                    lines.append(f"# TYPE {base} {m_type}")
                if value == int(value):
                    lines.append(f"{key} {int(value)}")
                else:
                    lines.append(f"{key} {value}")
        return "\n".join(lines) + "\n"


METRICS = MetricsRegistry()


def initialize_metrics() -> None:
    """Declares the platform metric set once at startup."""
    METRICS.declare(
        "cyber64_http_requests_total",
        "counter",
        "Total HTTP requests handled by the mission control backend.",
    )
    METRICS.declare(
        "cyber64_http_request_duration_seconds",
        "counter",
        "Cumulative request processing time in seconds.",
    )
    METRICS.declare(
        "cyber64_http_requests_in_flight",
        "gauge",
        "HTTP requests currently being processed.",
    )
    METRICS.declare(
        "cyber64_login_failures_total",
        "counter",
        "Failed authentication attempts observed by the backend.",
    )
    METRICS.declare(
        "cyber64_login_lockouts_total",
        "counter",
        "Login attempts rejected by throttling/lockout policy.",
    )
    METRICS.declare(
        "cyber64_csrf_rejections_total",
        "counter",
        "State-changing requests rejected for missing or invalid CSRF tokens.",
    )
    METRICS.declare(
        "cyber64_verification_runs_total",
        "counter",
        "Verification runs by final gate decision.",
    )
    METRICS.declare(
        "cyber64_evidence_records_total",
        "counter",
        "Evidence records committed (approximation, incremented per run).",
    )


def render_metrics() -> str:
    return METRICS.render()
