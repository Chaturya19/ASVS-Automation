"""
CYBER-64: Centralized Runtime Configuration
Software Modelling & DevOps Specialization

Single source of truth for environment-driven configuration. Every runtime
component (dashboard backend, verifier, pipeline, database, evidence vault)
reads its settings from here so that deployments are configured through the
environment rather than code edits.

Environment profiles:
  - development (default): developer-friendly, docs enabled, CSRF relaxed
  - production            : fail-closed security defaults (see below)
  - test                  : deterministic, rate limits disabled

Security-relevant production defaults:
  - CSRF enforcement enabled for cookie-authenticated mutations
  - Session cookies flagged Secure + HttpOnly + SameSite=Lax
  - Interactive API docs (/docs, /openapi.json) disabled
  - Self-service registration limited to non-privileged roles
  - PBKDF2-HMAC-SHA256 password hashing at 600,000 iterations
  - Login throttling / lockout enabled
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent

VALID_ENVIRONMENTS = ("development", "production", "test")

# OWASP 2023+ guidance for PBKDF2-HMAC-SHA256
DEFAULT_PBKDF2_ITERATIONS = 600_000


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader. Never overrides variables already set in the environment."""
    if not path.exists():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _env_str(name: str, default: Optional[str]) -> Optional[str]:
    value = os.environ.get(name)
    if value is None or value.strip() == "":
        return default
    return value.strip()


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int, minimum: Optional[int] = None) -> int:
    value = os.environ.get(name)
    if value is None or value.strip() == "":
        return default
    try:
        parsed = int(value.strip())
    except ValueError:
        raise ValueError(f"Environment variable {name} must be an integer, got: {value!r}")
    if minimum is not None and parsed < minimum:
        raise ValueError(f"Environment variable {name} must be >= {minimum}, got: {parsed}")
    return parsed


def _env_path(name: str, default: Path) -> Path:
    value = _env_str(name, None)
    if value is None:
        return default
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = REPO_ROOT / candidate
    return candidate


@dataclass(frozen=True)
class Settings:
    """Immutable, validated runtime configuration snapshot."""

    env: str

    # Network binding
    host: str
    port: int
    workload_host: str
    workload_port: int
    target_url: str

    # Storage
    database_path: Path
    evidence_dir: Path
    checkpoints_dir: Path
    reports_dir: Path

    # Cryptography
    signing_key_hex: Optional[str]
    pbkdf2_iterations: int
    session_ttl_hours: int

    # Security posture
    csrf_enabled: bool
    cookie_secure: bool
    enable_api_docs: bool
    allow_self_registration: bool
    trust_proxy_headers: bool

    # Login throttling
    login_rate_limit_enabled: bool
    login_max_attempts: int
    login_window_seconds: int
    login_lockout_seconds: int

    # Observability
    log_level: str
    log_format: str

    warnings: List[str] = field(default_factory=list)

    @property
    def is_production(self) -> bool:
        return self.env == "production"

    @property
    def is_test(self) -> bool:
        return self.env == "test"

    @classmethod
    def load(cls, env_file: Optional[Path] = None) -> "Settings":
        """Builds settings from environment variables (and an optional .env file)."""
        _load_dotenv(env_file if env_file is not None else REPO_ROOT / ".env")

        env = (_env_str("CYBER64_ENV", "development") or "development").lower()
        if env not in VALID_ENVIRONMENTS:
            raise ValueError(
                f"CYBER64_ENV must be one of {VALID_ENVIRONMENTS}, got: {env!r}"
            )
        production = env == "production"

        signing_key = _env_str("CYBER64_SIGNING_KEY", None)
        warnings: List[str] = []

        settings = cls(
            env=env,
            host=_env_str("CYBER64_HOST", "127.0.0.1") or "127.0.0.1",
            port=_env_int("CYBER64_PORT", 8000, minimum=1),
            workload_host=_env_str("CYBER64_WORKLOAD_HOST", "127.0.0.1") or "127.0.0.1",
            workload_port=_env_int("CYBER64_WORKLOAD_PORT", 8001, minimum=1),
            target_url=_env_str("CYBER64_TARGET_URL", "http://127.0.0.1:8001")
            or "http://127.0.0.1:8001",
            database_path=_env_path("CYBER64_DATABASE_PATH", REPO_ROOT / "cyber64.db"),
            evidence_dir=_env_path("CYBER64_EVIDENCE_DIR", REPO_ROOT / "evidence"),
            checkpoints_dir=_env_path(
                "CYBER64_CHECKPOINTS_DIR", REPO_ROOT / "recovery" / "checkpoints"
            ),
            reports_dir=_env_path("CYBER64_REPORTS_DIR", REPO_ROOT / "reports"),
            signing_key_hex=signing_key,
            pbkdf2_iterations=_env_int(
                "CYBER64_PBKDF2_ITERATIONS", DEFAULT_PBKDF2_ITERATIONS, minimum=100_000
            ),
            session_ttl_hours=_env_int("CYBER64_SESSION_TTL_HOURS", 8, minimum=1),
            csrf_enabled=_env_bool("CYBER64_CSRF_ENABLED", production),
            cookie_secure=_env_bool("CYBER64_COOKIE_SECURE", production),
            enable_api_docs=_env_bool("CYBER64_ENABLE_API_DOCS", not production),
            allow_self_registration=_env_bool(
                "CYBER64_ALLOW_SELF_REGISTRATION", not production
            ),
            trust_proxy_headers=_env_bool("CYBER64_TRUST_PROXY_HEADERS", False),
            login_rate_limit_enabled=_env_bool(
                "CYBER64_LOGIN_RATE_LIMIT_ENABLED", production
            ),
            login_max_attempts=_env_int("CYBER64_LOGIN_MAX_ATTEMPTS", 10, minimum=1),
            login_window_seconds=_env_int(
                "CYBER64_LOGIN_WINDOW_SECONDS", 300, minimum=10
            ),
            login_lockout_seconds=_env_int(
                "CYBER64_LOGIN_LOCKOUT_SECONDS", 900, minimum=30
            ),
            log_level=(_env_str("CYBER64_LOG_LEVEL", "INFO") or "INFO").upper(),
            log_format=(_env_str(
                "CYBER64_LOG_FORMAT", "json" if production else "text"
            ) or "text").lower(),
            warnings=warnings,
        )

        settings.validate()
        return settings

    def validate(self) -> None:
        """Fails fast on unsafe or malformed configuration."""
        if self.log_format not in ("json", "text"):
            raise ValueError("CYBER64_LOG_FORMAT must be 'json' or 'text'")
        if self.signing_key_hex is not None:
            if not re.fullmatch(r"[0-9a-fA-F]{64}", self.signing_key_hex):
                raise ValueError(
                    "CYBER64_SIGNING_KEY must be exactly 64 hexadecimal characters "
                    "(32-byte Ed25519 private key)."
                )
        if self.is_production:
            if self.signing_key_hex is None:
                raise ValueError(
                    "CYBER64_SIGNING_KEY is required in production; refusing to start with "
                    "an ephemeral evidence-signing key. Configure a persistent 32-byte "
                    "Ed25519 private key (64 hexadecimal characters)."
                )
            if not self.cookie_secure and self.trust_proxy_headers:
                # Secure flag off behind a TLS-terminating proxy is contradictory.
                raise ValueError(
                    "CYBER64_COOKIE_SECURE must be enabled in production when "
                    "CYBER64_TRUST_PROXY_HEADERS is enabled."
                )

    def summary(self) -> dict:
        """Safe-to-log configuration summary (no secrets)."""
        return {
            "env": self.env,
            "host": self.host,
            "port": self.port,
            "target_url": self.target_url,
            "database_path": str(self.database_path),
            "evidence_dir": str(self.evidence_dir),
            "csrf_enabled": self.csrf_enabled,
            "cookie_secure": self.cookie_secure,
            "api_docs_enabled": self.enable_api_docs,
            "self_registration": self.allow_self_registration,
            "login_rate_limit": self.login_rate_limit_enabled,
            "pbkdf2_iterations": self.pbkdf2_iterations,
            "log_level": self.log_level,
            "log_format": self.log_format,
            "signing_key_configured": self.signing_key_hex is not None,
        }


_settings: Optional[Settings] = None


def get_settings() -> Settings:
    """Returns the process-wide settings singleton."""
    global _settings
    if _settings is None:
        _settings = Settings.load()
    return _settings


def reload_settings() -> Settings:
    """Re-reads settings from the environment (used by tests and tooling)."""
    global _settings
    _settings = Settings.load()
    return _settings
