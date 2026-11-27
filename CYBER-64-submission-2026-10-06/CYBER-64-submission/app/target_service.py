"""
CYBER-64: Bundled Demonstration Microservice (System Under Test)

The reference workload used by the embedded demo runner (run.py), the
docker-compose stack, and the Kubernetes target-workload service. It is a
deliberately configurable application used to exercise the verification
engine end-to-end; the platform control plane (backend/) never imports it.

Modes (WORKLOAD_MODE):
 - 'clean': Secure, compliant with benchmark checks
 - 'vulnerable': Seeded with security violations (weak auth, missing headers, debug exposed)
 - 'drift': Simulates post-release configuration/dependency drift
"""

from fastapi import FastAPI, Header, HTTPException, Depends, status, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
import os
from typing import Optional

app = FastAPI(
    title="Automating Application Security Verification Against a Graded System - Demo Workload",
    version="1.0.0",
    docs_url="/docs",
    redoc_url=None
)

def get_workload_mode() -> str:
    return os.getenv("WORKLOAD_MODE", "clean").lower()

def get_debug_mode() -> bool:
    mode = get_workload_mode()
    return os.getenv("APP_DEBUG", "false").lower() == "true" or mode in ("vulnerable", "drift")

# In-memory revocation blacklist for NT-5 testing
REVOKED_TOKENS = set()


class UserInputPayload(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    query: str = Field(..., max_length=200)


def verify_bearer_token(authorization: str = Header(None)) -> dict:
    """Authentication dependency validating Bearer tokens."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or malformed Authorization header"
        )

    token = authorization.split("Bearer ")[1].strip()

    # Seeded vulnerability: In 'vulnerable' mode, allow token 'test-bypass-token'
    if get_workload_mode() == "vulnerable" and token == "test-bypass-token":
        return {"sub": "bypass-user", "role": "admin"}

    # NT-5 Revocation check
    if token in REVOKED_TOKENS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been explicitly revoked"
        )

    # Valid token signatures
    if token == "valid-admin-token-xyz":
        return {"sub": "sarah-chen", "role": "admin"}
    elif token in ("valid-developer-token-abc", "valid-user-token-abc", "stale-session-token-to-revoke", "user-token-for-revocation-test"):
        return {"sub": "alex-dev", "role": "developer"}
    elif token == "valid-auditor-token-123":
        return {"sub": "marcus-audit", "role": "auditor"}

    else:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or forged cryptographic token signature"
        )


def verify_admin_role(user: dict = Depends(verify_bearer_token)) -> dict:
    """RBAC validation: Requires 'admin' role."""
    if user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Administrative privileges required"
        )
    return user


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    mode = get_workload_mode()

    # In vulnerable or drift modes, headers are omitted or degraded
    if mode == "clean":
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    elif mode == "drift":
        # Simulates configuration drift: Content-Security-Policy is accidentally stripped
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
    # In 'vulnerable' mode, no security headers are appended

    return response


@app.get("/health")
def health_liveness():
    """Kubernetes liveness probe endpoint (deliberately unauthenticated)."""
    return {"status": "ok", "service": "cyber64-target-workload"}


@app.get("/ready")
def health_readiness():
    """Kubernetes readiness probe endpoint (deliberately unauthenticated)."""
    return {"status": "ready", "mode": get_workload_mode()}


@app.get("/api/v1/public/info")
def get_public_info():
    """Unprotected endpoint: accessible anonymously."""
    mode = get_workload_mode()
    return {
        "service": "CYBER-64 Target Workload",
        "mode": mode,
        "debug": get_debug_mode(),
        "status": "operational",
        "description": "Seeded benchmark application under security verification"
    }


@app.get("/api/v1/protected/data")
def get_protected_data(user: dict = Depends(verify_bearer_token)):
    """Requires authenticated token (REQ-AUTH-001)."""
    return {
        "status": "success",
        "user": user["sub"],
        "role": user["role"],
        "payload": "Sensitive telemetry dataset verified by ASVS policy."
    }


@app.get("/api/v1/admin/audit")
def get_admin_audit(admin: dict = Depends(verify_admin_role)):
    """Requires 'admin' role (REQ-AC-001)."""
    return {
        "status": "success",
        "admin": admin["sub"],
        "audit_logs": [
            {"event": "AUTH_SUCCESS", "timestamp": "2026-09-29T10:00:00Z"},
            {"event": "POLICY_CHECK", "status": "COMPLIANT"}
        ]
    }


@app.get("/api/v1/storage/view")
def view_storage_file(file: str = "report.txt"):
    """Path traversal endpoint (REQ-AC-002)."""
    mode = get_workload_mode()

    # Clean mode enforces strict validation against traversal
    if mode == "clean":
        if ".." in file or "/" in file or "\\" in file:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Security violation: Path traversal attempt detected"
            )
        return {"file": file, "content": f"Secure content of {file}"}
    else:
        # Vulnerable mode allows simulated traversal
        if ".." in file:
            return {
                "file": file,
                "warning": "VULNERABILITY DETECTED",
                "content": "root:x:0:0:root:/root:/bin/bash (Simulated file leak)"
            }
        return {"file": file, "content": f"Content of {file}"}


@app.post("/api/v1/validate/input")
def process_user_input(payload: UserInputPayload):
    """Input validation & injection prevention (REQ-INP-001)."""
    mode = get_workload_mode()

    # In vulnerable mode, simulates unhandled SQL syntax error leakage
    if mode in ("vulnerable", "drift") and ("'" in payload.query or "--" in payload.query):
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": "DatabaseSyntaxError",
                "message": f"Syntax error near '{payload.query}': Unhandled SQL query exception",
                "stack_trace": "Traceback (most recent call last): db_engine.execute()"
            }
        )

    # Clean mode enforces structured input validation: reject SQLi/script
    # metacharacters with HTTP 422 (REQ-INP-001 contract with the analyzer)
    if mode == "clean":
        injection_signatures = (
            "' or", '" or', "--", "/*", "*/", "union select",
            "; drop", "sleep(", "<script",
        )
        lowered_query = payload.query.lower()
        if any(sig in lowered_query for sig in injection_signatures):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Unprocessable input: potential SQL injection or script pattern rejected by structured validation"
            )

    return {
        "status": "accepted",
        "processed_username": payload.username,
        "query_length": len(payload.query)
    }


@app.post("/api/v1/auth/revoke")
@app.post("/api/v1/token/revoke")
def revoke_token(request: Request, token: Optional[str] = None, payload: Optional[dict] = None):
    """Explicit token revocation endpoint for NT-5."""
    tok = token or request.query_params.get("token")
    if not tok and payload:
        tok = payload.get("token")
    if not tok:
        raise HTTPException(status_code=400, detail="Missing token field")
    REVOKED_TOKENS.add(tok)
    return {"status": "revoked", "token": tok}
