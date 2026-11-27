"""
CYBER-64: Demo Workload Entrypoint (Stable Import Surface)

Thin re-export of the canonical bundled demonstration workload in
app/target_service.py. All internal consumers (run.py, verifier tooling,
tests) import from this module; the implementation lives in target_service.py
so the production container image can serve the workload without shipping
the tests/ package.
"""

from app.target_service import (
    app,
    get_workload_mode,
    get_debug_mode,
    REVOKED_TOKENS,
    UserInputPayload,
    verify_bearer_token,
    verify_admin_role
)

__all__ = [
    "app",
    "get_workload_mode",
    "get_debug_mode",
    "REVOKED_TOKENS",
    "UserInputPayload",
    "verify_bearer_token",
    "verify_admin_role"
]
