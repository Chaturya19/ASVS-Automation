"""
CYBER-64: Release Gate Regression Tests
Software Modelling & DevOps Specialization

Tests:
  - REG-01: HOLD decision exits with code 2
  - REG-02: BLOCK decision exits with code 1
  - REG-03: ERROR decision exits with code 3
  - REG-08: Scanner exception produces ERROR
  - REG-24: Immature adapter PASS blocked from release
"""

import pytest
from verifier.contracts import (
    VerificationResult,
    VerificationStatus,
    TargetProfile,
    AdapterState,
    Severity,
    OracleVerdict
)
from verifier.policy import evaluate_release_gate


@pytest.fixture
def base_profile():
    return TargetProfile(
        profile_name="level-1",
        target_id="TARGET-01",
        target_version="1.0.0",
        mandatory_requirements=["v5.0.0-15.2.1", "v5.0.0-2.1.1"]
    )


def test_reg01_hold_exit_code_2(base_profile):
    """REG-01: Verifies that an unverified mandatory requirement produces HOLD with exit code 2."""
    findings = [
        VerificationResult(
            verification_id="v1", run_id="r1", target_id="TARGET-01", target_version="1.0.0",
            asvs_id="v5.0.0-15.2.1", test_id="t1", status=VerificationStatus.PASS,
            adapter_name="sca", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
            reason="Pass"
        ),
        VerificationResult(
            verification_id="v2", run_id="r1", target_id="TARGET-01", target_version="1.0.0",
            asvs_id="v5.0.0-2.1.1", test_id="t2", status=VerificationStatus.UNVERIFIABLE,
            adapter_name="sast", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
            reason="External service unavailable"
        )
    ]
    oracle_verdicts = [
        OracleVerdict(verdict_id="ov1", asvs_id="v5.0.0-15.2.1", is_evaluated=True, is_mismatch=False, primary_status=VerificationStatus.PASS, rationale="ok"),
        OracleVerdict(verdict_id="ov2", asvs_id="v5.0.0-2.1.1", is_evaluated=True, is_mismatch=False, primary_status=VerificationStatus.UNVERIFIABLE, rationale="ok")
    ]

    decision, rationale, exit_code = evaluate_release_gate(
        target_profile=base_profile,
        findings=findings,
        oracle_verdicts=oracle_verdicts,
        evidence_valid=True,
        anchor_valid=True,
        scan_status="SUCCESS",
        execution_errors=[]
    )

    assert decision == "HOLD"
    assert exit_code == 2
    assert "UNVERIFIABLE" in rationale


def test_reg02_block_exit_code_1(base_profile):
    """REG-02: Verifies that a security violation produces BLOCK with exit code 1."""
    findings = [
        VerificationResult(
            verification_id="v1", run_id="r1", target_id="TARGET-01", target_version="1.0.0",
            asvs_id="v5.0.0-15.2.1", test_id="t1", status=VerificationStatus.PASS,
            adapter_name="sca", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
            reason="Pass"
        ),
        VerificationResult(
            verification_id="v2", run_id="r1", target_id="TARGET-01", target_version="1.0.0",
            asvs_id="v5.0.0-2.1.1", test_id="t2", status=VerificationStatus.FAIL,
            severity=Severity.HIGH,
            adapter_name="sast", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
            reason="Dangerous sink detected: os.system"
        )
    ]
    oracle_verdicts = [
        OracleVerdict(verdict_id="ov1", asvs_id="v5.0.0-15.2.1", is_evaluated=True, is_mismatch=False, primary_status=VerificationStatus.PASS, rationale="ok"),
        OracleVerdict(verdict_id="ov2", asvs_id="v5.0.0-2.1.1", is_evaluated=True, is_mismatch=False, primary_status=VerificationStatus.FAIL, rationale="ok")
    ]

    decision, rationale, exit_code = evaluate_release_gate(
        target_profile=base_profile,
        findings=findings,
        oracle_verdicts=oracle_verdicts,
        evidence_valid=True,
        anchor_valid=True,
        scan_status="SUCCESS",
        execution_errors=[]
    )

    assert decision == "BLOCK"
    assert exit_code == 1
    assert "violation" in rationale.lower()


def test_reg03_error_exit_code_3(base_profile):
    """REG-03: Verifies that engine infrastructure error produces ERROR with exit code 3."""
    decision, rationale, exit_code = evaluate_release_gate(
        target_profile=base_profile,
        findings=[],
        oracle_verdicts=[],
        evidence_valid=False,
        anchor_valid=False,
        scan_status="FAILED",
        execution_errors=["Database connection failed"]
    )

    assert decision == "ERROR"
    assert exit_code == 3


def test_reg08_scanner_exception_produces_error(base_profile):
    """REG-08: Verifies that scanner exceptions produce ERROR exit code 3."""
    decision, rationale, exit_code = evaluate_release_gate(
        target_profile=base_profile,
        findings=[],
        oracle_verdicts=[],
        evidence_valid=True,
        anchor_valid=True,
        scan_status="SUCCESS",
        execution_errors=["Parser crash in AST visitor: unexpected EOF"]
    )

    assert decision == "ERROR"
    assert exit_code == 3
    assert "Parser crash" in rationale


def test_reg24_immature_adapter_pass_blocked(base_profile):
    """REG-24: Verifies that an immature adapter (PLANNED/IMPLEMENTED) claiming PASS is blocked."""
    findings = [
        VerificationResult(
            verification_id="v1", run_id="r1", target_id="TARGET-01", target_version="1.0.0",
            asvs_id="v5.0.0-15.2.1", test_id="t1", status=VerificationStatus.PASS,
            adapter_name="sca", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
            reason="Pass"
        ),
        VerificationResult(
            verification_id="v2", run_id="r1", target_id="TARGET-01", target_version="1.0.0",
            asvs_id="v5.0.0-2.1.1", test_id="t2", status=VerificationStatus.PASS,
            adapter_name="prototype_sast", adapter_version="0.1",
            adapter_state=AdapterState.IMPLEMENTED,  # Immature adapter!
            reason="Preliminary scan clean"
        )
    ]

    decision, rationale, exit_code = evaluate_release_gate(
        target_profile=base_profile,
        findings=findings,
        oracle_verdicts=[],
        evidence_valid=True,
        anchor_valid=True,
        scan_status="SUCCESS",
        execution_errors=[]
    )

    # Immature adapter claiming PASS cannot ALLOW release; it must HOLD
    assert decision == "HOLD"
    assert exit_code == 2
    assert "Immature adapter" in rationale


def test_reg25_missing_evidence_reference_holds_release(base_profile):
    """A PASS with no committed evidence reference must never ALLOW."""
    findings = [
        VerificationResult(
            verification_id="v1", run_id="r1", target_id="TARGET-01", target_version="1.0.0",
            asvs_id="v5.0.0-15.2.1", test_id="t1", status=VerificationStatus.PASS,
            adapter_name="sca", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
            reason="Pass", raw_evidence_ref="EVID-1"
        ),
        VerificationResult(
            verification_id="v2", run_id="r1", target_id="TARGET-01", target_version="1.0.0",
            asvs_id="v5.0.0-2.1.1", test_id="t2", status=VerificationStatus.PASS,
            adapter_name="sast", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
            reason="Pass"
        )
    ]
    oracle_verdicts = [
        OracleVerdict(verdict_id="ov1", asvs_id=f.asvs_id, is_evaluated=True,
                      is_mismatch=False, primary_status=VerificationStatus.PASS, rationale="ok")
        for f in findings
    ]
    decision, rationale, exit_code = evaluate_release_gate(
        target_profile=base_profile, findings=findings, oracle_verdicts=oracle_verdicts,
        evidence_valid=True, anchor_valid=True, scan_status="SUCCESS", execution_errors=[]
    )
    assert decision == "HOLD"
    assert exit_code == 2
    assert "evidence references" in rationale


def test_reg26_empty_profile_cannot_allow():
    """An empty/invalid profile must not pass vacuously."""
    decision, rationale, exit_code = evaluate_release_gate(
        target_profile=TargetProfile(mandatory_requirements=[]), findings=[], oracle_verdicts=[],
        evidence_valid=True, anchor_valid=True, scan_status="SUCCESS", execution_errors=[]
    )
    assert decision == "HOLD"
    assert exit_code == 2
    assert "no mandatory requirements" in rationale


def test_reg27_missing_oracle_verdict_holds_release(base_profile):
    """A mandatory PASS without an evaluated independent oracle cannot ALLOW."""
    findings = [
        VerificationResult(
            verification_id=f"v{i}", run_id="r1", target_id="TARGET-01", target_version="1.0.0",
            asvs_id=req_id, test_id=f"t{i}", status=VerificationStatus.PASS,
            adapter_name="scanner", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
            reason="Pass", raw_evidence_ref=f"EVID-{i}"
        )
        for i, req_id in enumerate(base_profile.mandatory_requirements, start=1)
    ]
    decision, rationale, exit_code = evaluate_release_gate(
        target_profile=base_profile, findings=findings, oracle_verdicts=[],
        evidence_valid=True, anchor_valid=True, scan_status="SUCCESS", execution_errors=[]
    )
    assert decision == "HOLD"
    assert exit_code == 2
    assert "oracle verdict" in rationale
