"""
CYBER-64: Production Hardening Regression Tests

Covers the production-readiness hardening pass:

  * Central configuration with fail-closed production defaults
  * DB-backed session durability (survives process restart)
  * Registration privilege-escalation guards (bootstrap + admin-only ADMIN)
  * Weak-password rejection and PBKDF2 iteration agility
  * Login throttling / lockout
  * CSRF enforcement for cookie-authenticated mutations
  * Security headers, health/readiness and metrics endpoints
"""

import hashlib

import pytest
from fastapi.testclient import TestClient

from backend.auth import (
    AuthManager,
    LEGACY_PBKDF2_ITERATIONS,
    LoginThrottledError,
    SESSION_COOKIE_NAME,
    hash_password,
    verify_password,
)
from core.config import Settings, get_settings, reload_settings
from database.db import DatabaseManager


@pytest.fixture
def auth_mgr(tmp_path):
    db = DatabaseManager(tmp_path / "hardening.db")
    return AuthManager(db)


@pytest.fixture
def production_env(monkeypatch):
    """Reloads the live settings singleton under CYBER64_ENV=production.

    A valid persistent signing key is injected because production now fails
    closed without one; these tests exercise registration/CSRF behavior, not
    key provisioning.
    """
    monkeypatch.setenv("CYBER64_ENV", "production")
    monkeypatch.setenv("CYBER64_SIGNING_KEY", "ab" * 32)
    reload_settings()
    yield get_settings()
    monkeypatch.undo()
    reload_settings()


# ---------------------------------------------------------------------------
# Central configuration
# ---------------------------------------------------------------------------

def test_production_profile_defaults_are_fail_closed(monkeypatch):
    monkeypatch.setenv("CYBER64_ENV", "production")
    monkeypatch.setenv("CYBER64_SIGNING_KEY", "ab" * 32)
    settings = Settings.load()

    assert settings.is_production
    assert settings.csrf_enabled is True
    assert settings.cookie_secure is True
    assert settings.enable_api_docs is False
    assert settings.allow_self_registration is False
    assert settings.login_rate_limit_enabled is True
    assert settings.log_format == "json"
    assert settings.pbkdf2_iterations >= 600_000


def test_production_requires_persistent_signing_key(monkeypatch):
    """Production must fail closed rather than start on an ephemeral signing key."""
    monkeypatch.setenv("CYBER64_ENV", "production")
    monkeypatch.delenv("CYBER64_SIGNING_KEY", raising=False)
    with pytest.raises(ValueError, match="CYBER64_SIGNING_KEY is required in production"):
        Settings.load()


def test_invalid_signing_key_is_rejected(monkeypatch):
    monkeypatch.setenv("CYBER64_SIGNING_KEY", "not-a-valid-hex-key")
    with pytest.raises(ValueError):
        Settings.load()

    monkeypatch.setenv("CYBER64_SIGNING_KEY", "ab" * 32)
    assert Settings.load().signing_key_hex == "ab" * 32


# ---------------------------------------------------------------------------
# Session durability & storage
# ---------------------------------------------------------------------------

def test_session_persists_across_process_restart(tmp_path):
    db_file = tmp_path / "sessions.db"
    first = AuthManager(DatabaseManager(db_file))
    token, csrf_token = first.create_session({"username": "persist", "role": "DEVELOPER"})

    # Simulate a process restart: brand-new manager against the same database.
    second = AuthManager(DatabaseManager(db_file))
    session = second.get_session(token)
    assert session is not None
    assert session["user"]["username"] == "persist"
    assert session["csrf_token"] == csrf_token

    assert second.revoke_session(token)
    assert second.get_session(token) is None


def test_session_token_is_hashed_at_rest(tmp_path):
    db = DatabaseManager(tmp_path / "atrest.db")
    manager = AuthManager(db)
    token, _ = manager.create_session({"username": "hashprobe", "role": "AUDITOR"})

    stored = db.get_auth_session(hashlib.sha256(token.encode("utf-8")).hexdigest())
    assert stored is not None
    # The raw bearer token must never be persisted verbatim.
    assert token != stored["token_hash"]


# ---------------------------------------------------------------------------
# Registration policy
# ---------------------------------------------------------------------------

def test_registration_privilege_escalation_blocked(tmp_path, production_env):
    manager = AuthManager(DatabaseManager(tmp_path / "reg.db"))

    # First account bootstraps as ADMIN regardless of the requested role.
    bootstrap = manager.register_user("root-admin", "CorrectHorse9!", "DEVELOPER")
    assert bootstrap["role"] == "ADMIN"

    # Anonymous creation of privileged accounts is rejected.
    with pytest.raises(PermissionError):
        manager.register_user("evil-admin", "CorrectHorse9!", "ADMIN")

    # Self-registration is disabled in production by default.
    with pytest.raises(PermissionError):
        manager.register_user("sneaky", "CorrectHorse9!", "DEVELOPER")

    # An authenticated admin can create additional accounts.
    created = manager.register_user("sec-analyst", "CorrectHorse9!", "AUDITOR", actor=bootstrap)
    assert created["role"] == "AUDITOR"


def test_weak_password_rejected(auth_mgr):
    from backend.auth import COMMON_WEAK_PASSWORDS

    # Every denylist entry that satisfies the length policy must be rejected.
    for weak in COMMON_WEAK_PASSWORDS:
        if len(weak) < 8:
            continue  # already covered by the minimum-length policy
        with pytest.raises(ValueError):
            auth_mgr.register_user("weakling", weak, "DEVELOPER")


def test_pbkdf2_iteration_agility():
    legacy_hash, salt_hex = hash_password("IterationAgility1!", iterations=LEGACY_PBKDF2_ITERATIONS)

    assert verify_password("IterationAgility1!", legacy_hash, salt_hex, iterations=LEGACY_PBKDF2_ITERATIONS)
    # Verifying a legacy hash with the wrong (new) cost factor must fail closed.
    assert not verify_password(
        "IterationAgility1!", legacy_hash, salt_hex, iterations=get_settings().pbkdf2_iterations
    )


# ---------------------------------------------------------------------------
# Login throttling
# ---------------------------------------------------------------------------

def test_login_throttling_locks_out_after_repeated_failures(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER64_LOGIN_RATE_LIMIT_ENABLED", "true")
    monkeypatch.setenv("CYBER64_LOGIN_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("CYBER64_LOGIN_WINDOW_SECONDS", "300")
    monkeypatch.setenv("CYBER64_LOGIN_LOCKOUT_SECONDS", "900")
    reload_settings()
    try:
        manager = AuthManager(DatabaseManager(tmp_path / "throttle.db"))
        manager.register_user("victim", "CorrectHorse9!", "DEVELOPER")

        for _ in range(3):
            assert manager.authenticate_user("victim", "wrong-password", client_ip="203.0.113.7") is None

        with pytest.raises(LoginThrottledError):
            manager.authenticate_user("victim", "wrong-password", client_ip="203.0.113.7")

        # A different client IP is tracked independently.
        assert manager.authenticate_user("victim", "wrong-password", client_ip="198.51.100.9") is None
    finally:
        monkeypatch.undo()
        reload_settings()


# ---------------------------------------------------------------------------
# CSRF enforcement (cookie-authenticated mutations)
# ---------------------------------------------------------------------------

def test_csrf_enforced_for_cookie_mutations(tmp_path, monkeypatch, production_env):
    import backend.middleware  # noqa: F401  (import registers the module path for monkeypatch)
    from backend.app import app

    manager = AuthManager(DatabaseManager(tmp_path / "csrf.db"))
    monkeypatch.setattr("backend.middleware.auth_manager", manager)
    monkeypatch.setattr("backend.auth.auth_manager", manager)

    token, csrf_token = manager.create_session({"username": "csrf-probe", "role": "DEVELOPER"})

    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE_NAME, token)

    blocked = client.post("/api/mode", json={"mode": "clean"})
    assert blocked.status_code == 403
    assert "CSRF" in blocked.json()["error"]

    allowed = client.post(
        "/api/mode",
        json={"mode": "clean"},
        headers={"X-CSRF-Token": csrf_token},
    )
    assert allowed.status_code == 200


def test_bearer_clients_are_exempt_from_csrf(tmp_path, monkeypatch, production_env):
    import backend.middleware  # noqa: F401
    from backend.app import app

    manager = AuthManager(DatabaseManager(tmp_path / "csrf_bearer.db"))
    monkeypatch.setattr("backend.middleware.auth_manager", manager)
    monkeypatch.setattr("backend.auth.auth_manager", manager)

    token, _ = manager.create_session({"username": "ci-runner", "role": "DEVELOPER"})

    client = TestClient(app)
    resp = client.post(
        "/api/mode",
        json={"mode": "clean"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# Health, headers and metrics
# ---------------------------------------------------------------------------

def test_security_headers_and_probe_endpoints():
    from backend.app import app

    client = TestClient(app)

    health = client.get("/health", headers={"X-Request-ID": "probe-123"})
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.headers["X-Request-ID"] == "probe-123"
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"
    assert "Content-Security-Policy" in health.headers
    assert health.headers["Referrer-Policy"] == "no-referrer"

    ready = client.get("/ready")
    assert ready.status_code == 200
    body = ready.json()
    assert body["status"] == "ready"
    assert body["checks"]["database"] == "ok"
    assert body["checks"]["evidence_store"] == "ok"

    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "cyber64_http_requests_total" in metrics.text
