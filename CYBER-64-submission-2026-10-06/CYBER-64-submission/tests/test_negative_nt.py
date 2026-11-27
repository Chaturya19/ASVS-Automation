"""
CYBER-64: Mandatory Negative-Test and Recovery Campaign (Section 27)
Mandatory execution and automated validation of NT-1 through NT-5:
  NT-1: Unchecked requirements incorrectly shown as passing
  NT-2: Verification only at release (demonstrating drift detected in CI)
  NT-3: Findings without requirement traceability
  NT-4: Adversarial trust/identity/authorization bypass
  NT-5: Incorrect deny/revoke/expiry propagation
"""

import pytest
import os
from fastapi.testclient import TestClient
from app.main import app as target_app
from verifier.engine import VerificationOrchestrator
from verifier.core.models import VerificationFinding, VerificationStatus
from verifier.core.traceability import TraceabilityEngine
from verifier.requirements.registry import RequirementRegistry


@pytest.fixture
def client():
    return TestClient(target_app)


@pytest.fixture
def registry():
    return RequirementRegistry()


@pytest.fixture
def orchestrator(client, tmp_path):
    return VerificationOrchestrator(target_dir=str(tmp_path), test_client=client)


def test_nt1_unchecked_requirements_never_pass(orchestrator):
    """
    NT-1: Unchecked requirements shown as passing.
    Reproduce the failure: When an external interface is down or unavailable,
    the verifier must NEVER treat absence of failure as PASS.
    Expected safe behavior: Assigned UNVERIFIABLE, pipeline gated to HOLD/BLOCK.
    """
    res = orchestrator.run_full_verification()

    # Check that REQ-UNVERIF-001 (HSM key storage) was attempted but marked UNVERIFIABLE
    hsm_finding = next(f for f in res["findings"] if f["requirement_id"] == "REQ-UNVERIF-001")
    assert hsm_finding["status"] == VerificationStatus.UNVERIFIABLE.value
    assert hsm_finding["status"] != VerificationStatus.PASS.value
    assert res["gate_decision"] != "PASS"


def test_nt2_drift_detected_before_release(client, tmp_path):
    """
    NT-2: Verification only at release.
    Reproduce the failure: Post-release drift occurs (e.g. debug mode accidentally enabled in staging).
    Demonstrate: The continuous-delivery verification pipeline catches the defect immediately in CI,
    preventing release-only surprises.
    """
    os.environ["APP_DEBUG"] = "true"  # Simulating configuration drift in commit
    try:
        orch = VerificationOrchestrator(target_dir=str(tmp_path), test_client=client)
        res = orch.run_full_verification(run_mode="CI_COMMIT_HOOK")

        # Verify the drift was captured
        conf_finding = next(f for f in res["findings"] if f["requirement_id"] == "REQ-CONF-001")
        assert conf_finding["status"] == VerificationStatus.FAIL.value
        assert res["gate_decision"] == "BLOCK"
        assert "debug mode" in conf_finding["reason"].lower()
    finally:
        os.environ["APP_DEBUG"] = "false"


def test_nt3_findings_without_traceability_blocked(registry):
    """
    NT-3: Findings without requirement traceability.
    Reproduce findings without requirement traceability.
    Expected safe behavior: Route to explicit HOLD/BLOCK, never accept as PASS evidence.
    """
    traceability = TraceabilityEngine(registry)

    # Fabricate an untraceable finding claiming PASS
    untraceable_finding = VerificationFinding(
        finding_id="GHOST-FINDING-999",
        run_id="RUN-FAKE-01",
        correlation_id="CORR-FAKE-01",
        app_id="CYBER-64-APP",
        app_version="1.0.0",
        requirement_id="",  # Untraceable!
        test_id="TEST-FAKE-01",
        status=VerificationStatus.PASS,
        reason="Claiming compliance without requirement citation",
        expected_result={},
        observed_result={},
    )

    enforced = traceability.enforce_traceability(untraceable_finding)
    assert enforced.status == VerificationStatus.HOLD
    assert "TRACEABILITY VIOLATION" in enforced.reason


def test_nt4_adversarial_authorization_bypass(client):
    """
    NT-4: Adversarial trust/identity/authorization bypass.
    Reproduce an unauthorized adversarial path attempting administrative access.
    Expected safe behavior: Denied with HTTP 403, contained, valid state preserved.
    """
    # Adversary uses standard user token to invoke admin audit endpoint
    adversary_headers = {"Authorization": "Bearer valid-user-token-abc"}
    resp = client.get("/api/v1/admin/audit", headers=adversary_headers)

    assert resp.status_code == 403, "Adversarial access attempt must be rejected"
    assert "privileges required" in resp.json()["detail"].lower()


def test_nt5_revoked_token_propagation(client):
    """
    NT-5: Incorrect deny/revoke/expiry propagation.
    Reproduce a revoked token. An invalid authorization state must NOT continue
    to be treated as valid via stale caching.
    """
    token = "stale-session-token-to-revoke"
    admin_headers = {"Authorization": "Bearer valid-admin-token-xyz"}

    # Revoke the token
    client.post(f"/api/v1/auth/revoke?token={token}", headers=admin_headers)

    # Immediately request with revoked token
    revoked_headers = {"Authorization": f"Bearer {token}"}
    resp = client.get("/api/v1/protected/data", headers=revoked_headers)

    assert resp.status_code == 401
    assert "revoked" in resp.json()["detail"].lower()
