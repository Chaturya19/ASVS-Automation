"""
CYBER-64: Production Authentication & Role-Based Access Control (RBAC)
Software Modelling & DevOps Specialization

Enforces:
  1. PBKDF2-HMAC-SHA256 (600,000 iterations by default) with cryptographic
     random salt and stored iteration counts for hash agility.
  2. Zero hardcoded passwords or default credentials (AC-W, REG-23).
  3. Database-backed opaque session tokens (SHA-256 hashed at rest) that
     survive process restarts and span multiple workers.
  4. CSRF token issuance bound to each session for double-submit validation.
  5. Login throttling and lockout with audit evidence.
  6. Granular RBAC permissions (ADMIN, DEVELOPER, AUDITOR) (REG-12, REG-13)
     with privileged-role escalation protection.
"""

import hashlib
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List, Optional, Tuple

from fastapi import Request, HTTPException, Security, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from core.config import get_settings
from database.db import DatabaseManager
from database.models import UserAccountModel, AuditEventModel

# ---------------------------------------------------------------------------
# Constants & policy
# ---------------------------------------------------------------------------

# Historical iteration count used by pre-hardening releases. Rows created
# before the `password_iterations` column existed are verified at this cost.
LEGACY_PBKDF2_ITERATIONS = 100_000

ALLOWED_ROLES = ("ADMIN", "DEVELOPER", "AUDITOR")
SELF_REGISTRABLE_ROLES = ("DEVELOPER", "AUDITOR")
PRIVILEGED_ROLES = ("ADMIN",)

USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9._-]{3,64}$")
COMMON_WEAK_PASSWORDS = {
    "password", "password1", "password123", "12345678", "123456789",
    "qwerty123", "letmein", "admin123", "changeme", "welcome1",
}

SESSION_COOKIE_NAME = "appsec_session"

security_bearer = HTTPBearer(auto_error=False)


class LoginThrottledError(Exception):
    """Raised when an identifier exceeds the failed-login budget."""

    def __init__(self, message: str, retry_after_seconds: int):
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


# ---------------------------------------------------------------------------
# Password hashing primitives
# ---------------------------------------------------------------------------

def hash_password(
    password: str,
    salt: Optional[bytes] = None,
    iterations: Optional[int] = None,
) -> Tuple[str, str]:
    """Hashes a password with PBKDF2-HMAC-SHA256.

    Returns ``(hash_hex, salt_hex)``. The iteration count is stored alongside
    the hash in the user record (``password_iterations``) so that the cost
    factor can be raised over time without invalidating existing hashes.
    """
    if salt is None:
        salt = secrets.token_bytes(16)
    cost = iterations if iterations is not None else get_settings().pbkdf2_iterations
    pwd_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        cost,
    ).hex()
    return pwd_hash, salt.hex()


def verify_password(
    password: str,
    stored_hash: str,
    salt_hex: str,
    iterations: Optional[int] = None,
) -> bool:
    """Constant-time password verification.

    ``iterations`` must be the cost recorded with the hash; when omitted the
    configured default is used.
    """
    try:
        salt = bytes.fromhex(salt_hex)
    except (ValueError, TypeError):
        return False
    cost = iterations if iterations is not None else get_settings().pbkdf2_iterations
    candidate = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        cost,
    ).hex()
    return secrets.compare_digest(stored_hash, candidate)


def _session_token_hash(token: str) -> str:
    """Hashes an opaque session token for at-rest storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _password_policy_error(password: str) -> Optional[str]:
    """Returns a policy violation message, or None when the password is acceptable."""
    settings = get_settings()
    minimum = 12 if settings.is_production else 8
    if len(password) < minimum:
        return f"Password must be at least {minimum} characters long."
    if password.lower() in COMMON_WEAK_PASSWORDS:
        return "Password is too common and easily guessed."
    return None


# ---------------------------------------------------------------------------
# Auth manager
# ---------------------------------------------------------------------------

class AuthManager:
    """Enterprise authentication and session management service."""

    def __init__(self, db: Optional[DatabaseManager] = None):
        self.db = db or DatabaseManager()

    # -- Registration -------------------------------------------------------

    def register_user(
        self,
        username: str,
        password: str,
        role: str,
        actor: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Registers a user account with policy-enforced role assignment.

        Authorization rules:
          * The very first account bootstraps as ADMIN.
          * ADMIN accounts can only be created by an authenticated admin.
          * Non-privileged roles require either an authenticated admin or
            self-registration enabled (CYBER64_ALLOW_SELF_REGISTRATION).
        """
        settings = get_settings()
        clean_user = (username or "").strip().lower()
        clean_role = (role or "").strip().upper()

        if not USERNAME_PATTERN.fullmatch(clean_user):
            raise ValueError(
                "Username must be 3-64 characters using letters, digits, dot, dash or underscore."
            )
        if clean_role not in ALLOWED_ROLES:
            raise ValueError(f"Role must be one of {list(ALLOWED_ROLES)}.")

        policy_error = _password_policy_error(password or "")
        if policy_error:
            raise ValueError(policy_error)

        if self.db.get_user(clean_user):
            raise ValueError(f"Username '{clean_user}' already exists.")

        is_admin_actor = bool(actor) and str(actor.get("role", "")).upper() == "ADMIN"
        is_bootstrap = self.db.count_users() == 0

        if is_bootstrap:
            clean_role = "ADMIN"  # the first account is always the platform administrator
        elif clean_role in PRIVILEGED_ROLES and not is_admin_actor:
            raise PermissionError(
                "Creating an ADMIN account requires an authenticated administrator."
            )
        elif clean_role in SELF_REGISTRABLE_ROLES and not (is_admin_actor or settings.allow_self_registration):
            raise PermissionError(
                "Self-service registration is disabled. Ask an administrator to create your account."
            )

        iterations = settings.pbkdf2_iterations
        pwd_hash, salt_hex = hash_password(password, iterations=iterations)
        user_id = f"USR-{secrets.token_hex(6)}"

        self.db.create_user(UserAccountModel(
            user_id=user_id,
            username=clean_user,
            password_hash=pwd_hash,
            salt=salt_hex,
            role=clean_role,
            is_active=True,
            password_iterations=iterations,
        ))

        self.db.log_audit_event(AuditEventModel(
            event_id=f"AUD-{secrets.token_hex(6)}",
            actor=(actor or {}).get("username", "SYSTEM"),
            action="USER_REGISTERED",
            details=(
                f"User {clean_user} registered with role {clean_role}"
                + (" (bootstrap administrator)" if is_bootstrap else "")
            ),
        ))

        return {
            "user_id": user_id,
            "username": clean_user,
            "name": clean_user.title(),
            "role": clean_role,
        }

    # -- Authentication -----------------------------------------------------

    def _throttle_identifier(self, username: str, client_ip: Optional[str]) -> str:
        return f"{(client_ip or 'unknown').strip()}|{username}"

    def check_login_allowed(self, username: str, client_ip: Optional[str] = None) -> None:
        """Raises LoginThrottledError when the identifier is locked out."""
        settings = get_settings()
        if not settings.login_rate_limit_enabled:
            return
        identifier = self._throttle_identifier(username, client_ip)
        failures = self.db.count_recent_failed_attempts(identifier, settings.login_window_seconds)
        if failures < settings.login_max_attempts:
            return
        latest = self.db.latest_failed_attempt_at(identifier)
        if not latest:
            return
        try:
            latest_dt = datetime.fromisoformat(latest)
        except ValueError:
            return
        elapsed = (datetime.now(timezone.utc) - latest_dt).total_seconds()
        remaining = int(settings.login_lockout_seconds - elapsed)
        if remaining > 0:
            raise LoginThrottledError(
                f"Too many failed login attempts. Try again in {remaining} seconds.",
                retry_after_seconds=remaining,
            )

    def authenticate_user(
        self,
        username: str,
        password: str,
        client_ip: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Verifies credentials against database records.

        Raises LoginThrottledError when the account/IP is locked out; returns
        the user dict on success and None on invalid credentials.
        """
        clean_user = (username or "").strip().lower()
        identifier = self._throttle_identifier(clean_user, client_ip)

        # Fail closed on lockout before touching credentials.
        self.check_login_allowed(clean_user, client_ip)

        user_record = self.db.get_user(clean_user)
        authenticated = False
        if user_record and user_record.get("is_active"):
            authenticated = verify_password(
                password,
                user_record["password_hash"],
                user_record["salt"],
                iterations=user_record.get("password_iterations") or LEGACY_PBKDF2_ITERATIONS,
            )

        self.db.record_login_attempt(identifier, authenticated)

        if not authenticated:
            self.db.log_audit_event(AuditEventModel(
                event_id=f"AUD-{secrets.token_hex(6)}",
                actor=clean_user or "UNKNOWN",
                action="LOGIN_FAILED",
                details=f"Failed authentication attempt for '{clean_user}' from {client_ip or 'unknown'}.",
            ))
            return None

        self.db.record_user_login(clean_user)
        self.db.log_audit_event(AuditEventModel(
            event_id=f"AUD-{secrets.token_hex(6)}",
            actor=clean_user,
            action="LOGIN_SUCCESS",
            details=f"Successful authentication for '{clean_user}' from {client_ip or 'unknown'}.",
        ))

        return {
            "user_id": user_record["user_id"],
            "username": user_record["username"],
            "name": user_record["username"].title(),
            "role": user_record["role"],
        }

    # -- Sessions -----------------------------------------------------------

    def create_session(self, user: Dict[str, Any]) -> Tuple[str, str]:
        """Creates a DB-backed session token and paired CSRF token.

        Only the SHA-256 hash of the session token is persisted; the raw token
        is returned to the caller and never stored server-side.
        """
        settings = get_settings()
        token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(hours=settings.session_ttl_hours)

        username = str(user.get("username", "unknown"))
        self.db.create_auth_session(
            token_hash=_session_token_hash(token),
            csrf_token=csrf_token,
            user_id=str(user.get("user_id") or f"USR-SNAPSHOT-{secrets.token_hex(4)}"),
            username=username,
            role=str(user.get("role", "DEVELOPER")).upper(),
            expires_at=expires_at.isoformat(),
        )

        self.db.log_audit_event(AuditEventModel(
            event_id=f"AUD-{secrets.token_hex(6)}",
            actor=username,
            action="SESSION_CREATED",
            details=f"Session generated for {username} (expires {expires_at.isoformat()}).",
        ))

        return token, csrf_token

    def get_session(self, token: Optional[str]) -> Optional[Dict[str, Any]]:
        """Validates a session token and returns the active session record."""
        if not token:
            return None
        record = self.db.get_auth_session(_session_token_hash(token))
        if not record:
            return None
        return {
            "user": {
                "user_id": record["user_id"],
                "username": record["username"],
                "name": record["username"].title(),
                "role": record["role"],
            },
            "csrf_token": record["csrf_token"],
            "created_at": record["created_at"],
            "expires_at": record["expires_at"],
        }

    def revoke_session(self, token: Optional[str]) -> bool:
        """Revokes an active session."""
        if not token:
            return False
        revoked = self.db.revoke_auth_session(_session_token_hash(token))
        if revoked:
            self.db.log_audit_event(AuditEventModel(
                event_id=f"AUD-{secrets.token_hex(6)}",
                actor="SESSION",
                action="SESSION_REVOKED",
                details="User session explicitly revoked.",
            ))
        return revoked

    def cleanup_expired_sessions(self) -> int:
        """Housekeeping hook for startup/shutdown."""
        return self.db.delete_expired_auth_sessions()


# Singleton auth manager
auth_manager = AuthManager()


# ---------------------------------------------------------------------------
# Compatibility helpers (legacy call sites)
# ---------------------------------------------------------------------------

def verify_user(username: str, password: str) -> Optional[Dict[str, Any]]:
    return auth_manager.authenticate_user(username, password)


def create_session(user: Dict[str, Any]) -> str:
    token, _ = auth_manager.create_session(user)
    return token


def get_user_from_session(token: Optional[str]) -> Optional[Dict[str, Any]]:
    session = auth_manager.get_session(token)
    return session["user"] if session else None


def delete_session(token: Optional[str]) -> bool:
    return auth_manager.revoke_session(token)


# ---------------------------------------------------------------------------
# FastAPI dependencies
# ---------------------------------------------------------------------------

def get_current_user(
    request: Request,
    bearer: Optional[HTTPAuthorizationCredentials] = Security(security_bearer),
) -> Dict[str, Any]:
    """Extracts the authenticated user from a Bearer header or session cookie.

    Sets ``request.state.session`` so downstream CSRF validation can access the
    session-bound CSRF token without a second lookup.
    """
    token = None
    if bearer and bearer.credentials:
        token = bearer.credentials
    elif SESSION_COOKIE_NAME in request.cookies:
        token = request.cookies.get(SESSION_COOKIE_NAME)
    elif "Authorization" in request.headers:
        auth_hdr = request.headers.get("Authorization", "")
        if auth_hdr.startswith("Bearer "):
            token = auth_hdr[7:].strip()

    if not token:
        raise HTTPException(status_code=401, detail="Authentication credentials missing or expired.")

    session = auth_manager.get_session(token)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid or revoked session token.")

    request.state.session = session
    request.state.authenticated_via_cookie = bearer is None
    return session["user"]


def require_role(allowed_roles: List[str]):
    """Enforces Role-Based Access Control for endpoints (REG-12, REG-13)."""
    def role_dependency(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        role = user.get("role", "").upper()
        if role not in [r.upper() for r in allowed_roles]:
            raise HTTPException(
                status_code=403,
                detail=f"Forbidden: Access requires one of roles {allowed_roles}. Current role: {role}.",
            )
        return user
    return role_dependency
