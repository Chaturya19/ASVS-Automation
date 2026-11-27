"""
CYBER-64: Dynamic Application Security Testing Boundary Tests
Software Modelling & DevOps Specialization

Tests:
  - REG-06: 404 HTTP response never converts to PASS (strict O4 invariant)
  - REG-07: Unmapped routes produce UNVERIFIABLE
"""

import pytest
from unittest.mock import patch, MagicMock
from verifier.adapters.dast.openapi_probe import OpenAPIDASTProbeAdapter
from verifier.contracts import VerificationStatus


@pytest.fixture
def dast_adapter():
    return OpenAPIDASTProbeAdapter()


def test_reg06_404_never_pass(dast_adapter):
    """REG-06: 404 response must NEVER convert to PASS (Strict O4 Requirement)."""
    mock_resp = MagicMock()
    mock_resp.status_code = 404
    mock_resp.is_redirect = False

    target_context = {
        "target_id": "TARGET-API",
        "target_version": "1.0.0",
        "target_url": "https://api.example.com",
        "routes": [{"path": "/api/v1/missing_endpoint", "method": "GET", "requires_auth": False}]
    }

    with patch("verifier.security.ssrf.SSRFProtector.validate_url", return_value=(True, "Safe", ["93.184.216.34"])):
        with patch.object(dast_adapter, "_safe_request", return_value=(mock_resp, None)):
            res = dast_adapter.execute_verification(
                asvs_id="v5.0.0-4.1.1",
                target_context=target_context,
                run_id="run-404-test"
            )

    # Invariant: 404 must NOT be PASS
    assert res.status != VerificationStatus.PASS
    assert res.status == VerificationStatus.UNVERIFIABLE
    assert "404" in res.reason


def test_reg07_unmapped_route_unverifiable(dast_adapter):
    """REG-07: Probing with zero mapped routes must produce UNVERIFIABLE."""
    target_context = {
        "target_id": "TARGET-API",
        "target_version": "1.0.0",
        "target_url": "https://api.example.com",
        "routes": []  # Zero routes
    }

    with patch("verifier.security.ssrf.SSRFProtector.validate_url", return_value=(True, "Safe", ["93.184.216.34"])):
        res = dast_adapter.execute_verification(
            asvs_id="v5.0.0-4.1.1",
            target_context=target_context,
            run_id="run-unmapped-test"
        )

    assert res.status == VerificationStatus.UNVERIFIABLE
    assert "unmapped" in res.reason.lower() or "no mapped routes" in res.reason.lower()
