"""
CYBER-64: Unit & Integration Tests for Backend Authentication & RBAC
Software Modelling & DevOps Specialization
"""

import pytest
from database.db import DatabaseManager
from backend.auth import AuthManager, hash_password, verify_password


@pytest.fixture
def auth_mgr(tmp_path):
    db = DatabaseManager(tmp_path / "test_auth_suite.db")
    return AuthManager(db)


def test_password_hashing():
    pwd = "DynamicTestPassword!2026"
    h, salt = hash_password(pwd)
    assert h is not None
    assert salt is not None
    assert verify_password(pwd, h, salt) is True
    assert verify_password("WrongPassword123", h, salt) is False


def test_user_registration_and_auth(auth_mgr):
    reg = auth_mgr.register_user("test_admin_user", "SecureSecretPass123!", "ADMIN")
    assert reg["username"] == "test_admin_user"
    assert reg["role"] == "ADMIN"

    # Authenticate successfully
    auth = auth_mgr.authenticate_user("test_admin_user", "SecureSecretPass123!")
    assert auth is not None
    assert auth["username"] == "test_admin_user"

    # Authenticate failure
    auth_bad = auth_mgr.authenticate_user("test_admin_user", "WrongPass123!")
    assert auth_bad is None


def test_session_lifecycle(auth_mgr):
    user = {"username": "tester", "role": "DEVELOPER"}
    token, csrf_token = auth_mgr.create_session(user)
    assert token is not None
    assert csrf_token is not None

    session = auth_mgr.get_session(token)
    assert session is not None
    assert session["user"]["username"] == "tester"

    # Revoke
    assert auth_mgr.revoke_session(token) is True
    assert auth_mgr.get_session(token) is None
