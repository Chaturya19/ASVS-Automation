"""
CYBER-64: Seeded Microservice Application (Test Fixture Workload)
TEST FIXTURE ONLY - NEVER LOAD IN PRODUCTION RUNTIME

Compatibility shim: the canonical implementation now lives in
app/target_service.py (shipped in the production image so the bundled demo
workload can run without the tests/ package). This module preserves the
historical import path used by the test suite.

Provides configurable test workloads for negative tests and regression proofs:
 - Mode 'clean': Secure, compliant with benchmark checks
 - Mode 'vulnerable': Seeded with security violations (weak auth, missing headers, debug exposed)
 - Mode 'drift': Simulates post-release configuration/dependency drift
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
