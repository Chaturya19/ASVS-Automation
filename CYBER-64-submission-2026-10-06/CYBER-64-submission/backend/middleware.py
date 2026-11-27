"""
CYBER-64: Backend HTTP Middleware Stack
Software Modelling & DevOps Specialization

Layered, production-grade middleware for the mission control backend:

  1. RequestContextMiddleware  (outermost) - request IDs, structured access
     logs, latency metrics, and fail-closed JSON error responses for
     unhandled exceptions (no stack traces leak to clients).
  2. CSRFMiddleware - double-submit CSRF enforcement for cookie-auth
     state-changing requests when CYBER64_CSRF_ENABLED is active.
  3. SecurityHeadersMiddleware (innermost) - defensive response headers on
     every response, HSTS when serving over TLS.
"""

from __future__ import annotations

import secrets
import time
import uuid
from typing import Optional

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from backend.auth import SESSION_COOKIE_NAME, auth_manager
from core.config import Settings, get_settings
from core.observability import METRICS, get_logger

logger = get_logger("cyber64.http")

MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Authentication bootstrap endpoints cannot carry a session-bound CSRF token.
CSRF_EXEMPT_PATHS = frozenset({
    "/api/auth/login",
    "/api/auth/register",
})

# Content-Security-Policy for the dashboard UI. Inline handlers and the
# CDN-delivered Tailwind/Mermaid runtime are permitted; everything else is
# restricted to same-origin.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def request_client_ip(request: Request) -> Optional[str]:
    """Best-effort client IP, honoring trusted proxy headers when configured."""
    settings = get_settings()
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else None


def _is_https(request: Request, settings: Settings) -> bool:
    if request.url.scheme == "https":
        return True
    if settings.trust_proxy_headers:
        return request.headers.get("x-forwarded-proto", "").lower() == "https"
    return False


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Correlation IDs, structured access logging, metrics, and safe 500s."""

    async def dispatch(self, request: Request, call_next) -> Response:
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex[:16]
        request.state.request_id = request_id
        started = time.perf_counter()
        METRICS.inc("cyber64_http_requests_in_flight", 1)

        try:
            response = await call_next(request)
        except Exception:
            duration_ms = (time.perf_counter() - started) * 1000.0
            logger.exception(
                "Unhandled exception while processing request",
                extra={
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.url.path,
                    "duration_ms": round(duration_ms, 3),
                    "client_ip": request_client_ip(request),
                },
            )
            response = JSONResponse(
                status_code=500,
                content={
                    "error": "Internal server error.",
                    "request_id": request_id,
                },
            )
        finally:
            METRICS.inc("cyber64_http_requests_in_flight", -1)

        duration_ms = (time.perf_counter() - started) * 1000.0
        status_class = f"{response.status_code // 100}xx"
        METRICS.inc("cyber64_http_requests_total", 1, status_class=status_class)
        METRICS.inc("cyber64_http_request_duration_seconds", duration_ms / 1000.0)

        response.headers["X-Request-ID"] = request_id
        logger.info(
            "request",
            extra={
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": round(duration_ms, 3),
                "client_ip": request_client_ip(request),
            },
        )
        return response


class CSRFMiddleware(BaseHTTPMiddleware):
    """Double-submit CSRF enforcement for cookie-authenticated mutations.

    Bearer-token clients (CLI, CI runners) are exempt because browsers never
    attach Authorization headers cross-site. Requests without a session cookie
    pass through so endpoints can answer 401.
    """

    async def dispatch(self, request: Request, call_next) -> Response:
        settings = get_settings()

        if (
            not settings.csrf_enabled
            or request.method not in MUTATING_METHODS
            or request.url.path in CSRF_EXEMPT_PATHS
        ):
            return await call_next(request)

        if request.headers.get("authorization", "").startswith("Bearer "):
            return await call_next(request)

        session_token = request.cookies.get(SESSION_COOKIE_NAME)
        if not session_token:
            return await call_next(request)

        session = auth_manager.get_session(session_token)
        if not session:
            return await call_next(request)

        provided = request.headers.get("x-csrf-token", "")
        if not provided or not secrets.compare_digest(provided, session["csrf_token"]):
            METRICS.inc("cyber64_csrf_rejections_total", 1)
            logger.warning(
                "CSRF validation failed",
                extra={
                    "request_id": getattr(request.state, "request_id", None),
                    "method": request.method,
                    "path": request.url.path,
                    "client_ip": request_client_ip(request),
                },
            )
            return JSONResponse(
                status_code=403,
                content={
                    "error": "CSRF validation failed. Reload the page and retry.",
                    "request_id": getattr(request.state, "request_id", None),
                },
            )

        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Defensive headers applied to every response."""

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        settings = get_settings()

        headers = response.headers
        headers.setdefault("X-Content-Type-Options", "nosniff")
        headers.setdefault("X-Frame-Options", "DENY")
        headers.setdefault("Referrer-Policy", "no-referrer")
        headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")

        if _is_https(request, settings):
            headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )

        return response


def register_middleware(app) -> None:
    """Installs the middleware stack in execute order (outermost first)."""
    # add_middleware wraps; last added runs outermost.
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(CSRFMiddleware)
    app.add_middleware(RequestContextMiddleware)
