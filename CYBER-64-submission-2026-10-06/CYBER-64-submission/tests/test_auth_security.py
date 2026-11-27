"""
CYBER-64: Authentication & Authorization Security Tests
Software Modelling & DevOps Specialization

Tests:
  - REG-12: Unauthorized API access rejected with 401/403
  - REG-13: Anonymous chaos or pipeline trigger forbidden
  - REG-23: Zero hardcoded credentials in production codebase (AC-W)
"""

import pytest
import re
from pathlib import Path
from fastapi.testclient import TestClient
from backend.auth import AuthManager
from database.db import DatabaseManager


@pytest.fixture
def auth_mgr(tmp_path):
    db = DatabaseManager(tmp_path / "test_auth.db")
    return AuthManager(db)


def test_reg12_unauthorized_api_rejected():
    """REG-12: Unauthenticated requests to protected endpoints receive HTTP 401/403."""
    from backend.app import app
    client = TestClient(app)

    # Attempt to access protected dashboard/verification endpoint without auth header or cookie
    resp = client.post("/api/verify/start", json={"target_id": "test"})
    assert resp.status_code in (401, 403)


def test_reg13_anonymous_chaos_forbidden():
    """REG-13: Anonymous attempts to trigger chaos or system mutations are strictly forbidden."""
    from backend.app import app
    client = TestClient(app)

    # Attempt to trigger chaos injection without admin session
    resp = client.post("/api/chaos/inject", json={"mode": "DATABASE_DROP"})
    assert resp.status_code in (401, 403)


def test_reg23_zero_hardcoded_credentials():
    """REG-23: Codebase must contain zero hardcoded credentials, test passwords, or default secrets (AC-W).

    Tokens appearing inside the ``COMMON_WEAK_PASSWORDS`` denylist literal are
    exempt: they are policy data used to *reject* weak credentials, not usable
    credentials. Any occurrence elsewhere in the source tree is a violation.
    """
    root_dir = Path(__file__).resolve().parent.parent
    excluded = {".git", ".venv", "venv", "__pycache__", "fixtures", ".cache"}

    forbidden_tokens = [
        "admin123",
        "dev123",
        "auditor123",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    ]

    violating_files = []
    for p in root_dir.rglob("*.py"):
        if any(exc in set(p.parts) for exc in excluded):
            continue
        # Skip this test file itself
        if p.name == "test_auth_security.py":
            continue

        try:
            content = p.read_text(encoding="utf-8")
        except Exception:
            continue

        in_weak_password_literal = False
        for line in content.splitlines():
            if re.search(r"COMMON_WEAK_PASSWORDS\s*=\s*\{", line):
                in_weak_password_literal = True
                continue
            if in_weak_password_literal:
                if "}" in line:
                    in_weak_password_literal = False
                continue
            for token in forbidden_tokens:
                if token in line:
                    violating_files.append((str(p.relative_to(root_dir)), token))

    assert len(violating_files) == 0, f"Found hardcoded demo credentials in source files: {violating_files}"
