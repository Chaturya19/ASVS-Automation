"""
CYBER-64: Multi-Hop SSRF Defense & Sandbox Regression Tests
Software Modelling & DevOps Specialization

Tests:
  - REG-14: Workspace path traversal strictly rejected
  - REG-15: Loopback IP addresses rejected
  - REG-16: Cloud metadata IP and hostnames rejected
  - REG-17: HTTP redirect to private IP addresses blocked (AC-Z)
"""

import pytest
from verifier.security.ssrf import (
    SSRFProtector,
    SandboxManager,
    WorkspaceIsolationError
)


def test_reg14_path_traversal_rejected(tmp_path):
    """REG-14: Attempting to escape workspace via path traversal must raise WorkspaceIsolationError."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    with pytest.raises(WorkspaceIsolationError):
        SandboxManager.sanitize_path("../../etc/passwd", workspace)

    with pytest.raises(WorkspaceIsolationError):
        SandboxManager.sanitize_path("sub/../../..", workspace)


def test_reg15_loopback_rejected():
    """REG-15: Target URLs resolving to loopback addresses must be rejected."""
    loopback_targets = [
        "http://127.0.0.1:8080/admin",
        "http://localhost:5000/api",
        "http://[::1]:8000"
    ]
    for url in loopback_targets:
        is_safe, reason, _ = SSRFProtector.validate_url(url, allow_local=False)
        assert is_safe is False
        assert "restricted" in reason.lower() or "forbidden" in reason.lower() or "loopback" in reason.lower()


def test_reg16_cloud_metadata_rejected():
    """REG-16: Cloud instance metadata service endpoints must be strictly blocked."""
    metadata_targets = [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/"
    ]
    for url in metadata_targets:
        is_safe, reason, _ = SSRFProtector.validate_url(url, allow_local=False)
        assert is_safe is False
        assert "restricted" in reason.lower() or "forbidden" in reason.lower() or "blocked" in reason.lower()


def test_reg17_redirect_to_private_ip_blocked():
    """REG-17: Redirect from external endpoint to internal private/RFC1918 network must be blocked (AC-Z)."""
    orig_url = "https://public-api.example.com/login"
    bad_redirects = [
        "http://192.168.1.1/admin",
        "http://10.0.0.5:8080/internal",
        "http://172.16.0.1/status"
    ]
    for redir in bad_redirects:
        is_safe, reason = SSRFProtector.validate_redirect(orig_url, redir, allow_local=False)
        assert is_safe is False
        assert "restricted" in reason.lower() or "forbidden" in reason.lower() or "blocked" in reason.lower()
