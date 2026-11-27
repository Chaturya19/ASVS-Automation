"""
CYBER-64: Tests for Verification Engine & 5-State Contract
Validates O2/O3/O4 behavior and proves the critical rule:
An unverifiable requirement must NEVER silently become PASS.
"""

import pytest
from fastapi.testclient import TestClient
from app.main import app as target_app
from verifier.engine import VerificationOrchestrator
from verifier.core.models import VerificationStatus


@pytest.fixture
def client():
    return TestClient(target_app)


@pytest.fixture
def orchestrator(client, tmp_path):
    return VerificationOrchestrator(target_dir=str(tmp_path), test_client=client)


def test_o4_no_default_pass_rule(orchestrator):
    """
    CRITICAL O4 CONTRACT:
    Unverifiable requirements (e.g. HSM attestation, manual architectural review)
    must resolve to UNVERIFIABLE and cause a HOLD decision—NEVER PASS!
    """
    results = orchestrator.run_full_verification()

    # 1. Findings must contain UNVERIFIABLE statuses
    unverif_findings = [f for f in results["findings"] if f["status"] == VerificationStatus.UNVERIFIABLE.value]
    assert len(unverif_findings) >= 2, "Expected at least 2 unverifiable requirements in standard run"

    # 2. Gate decision must NOT be PASS
    assert results["gate_decision"] != "PASS", "Gate decision must never be PASS when unverified requirements exist"
    assert results["gate_decision"] in ("HOLD", "BLOCK")

    # 3. Specific requirements check
    hsm_finding = next((f for f in results["findings"] if f["requirement_id"] == "REQ-UNVERIF-001"), None)
    assert hsm_finding is not None
    assert hsm_finding["status"] == "UNVERIFIABLE"
    assert "HSM" in hsm_finding["reason"] or "hardware" in hsm_finding["reason"].lower()


def test_clean_mode_compliance(client, tmp_path):
    """Verifies that in clean mode, automatable requirements pass."""
    import os
    os.environ["WORKLOAD_MODE"] = "clean"
    orch = VerificationOrchestrator(target_dir=str(tmp_path), test_client=client)
    res = orch.run_full_verification()

    # Automatable requirements should pass
    auth1 = next(f for f in res["findings"] if f["requirement_id"] == "REQ-AUTH-001")
    assert auth1["status"] == "PASS"

    ac1 = next(f for f in res["findings"] if f["requirement_id"] == "REQ-AC-001")
    assert ac1["status"] == "PASS"


def test_vulnerable_mode_detection(client, tmp_path):
    """Verifies that when seeded vulnerabilities exist, they are detected as FAIL."""
    import os
    os.environ["WORKLOAD_MODE"] = "vulnerable"
    try:
        orch = VerificationOrchestrator(target_dir=str(tmp_path), test_client=client)
        res = orch.run_full_verification()

        # In vulnerable mode, security headers are omitted, debug is on
        conf1 = next(f for f in res["findings"] if f["requirement_id"] == "REQ-CONF-001")
        assert conf1["status"] == "FAIL"

        conf2 = next(f for f in res["findings"] if f["requirement_id"] == "REQ-CONF-002")
        assert conf2["status"] == "FAIL"

        assert res["gate_decision"] == "BLOCK"
    finally:
        os.environ["WORKLOAD_MODE"] = "clean"
