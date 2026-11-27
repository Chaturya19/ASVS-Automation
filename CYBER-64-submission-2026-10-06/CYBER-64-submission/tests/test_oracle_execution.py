"""
CYBER-64: Independent Oracle Execution Regression Tests
Software Modelling & DevOps Specialization

Tests:
  - REG-04: Oracle executes independently in verification pipeline
  - REG-05: Oracle mismatch halts release with HOLD (exit code 2)
"""

from verifier.contracts import (
    VerificationResult,
    VerificationStatus,
    TargetProfile,
    AdapterState
)
from verifier.oracle import evaluate_independent_oracle
from verifier.policy import evaluate_release_gate


def test_reg04_oracle_executes_in_pipeline():
    """REG-04: Independent oracle executes alongside primary adapter and records verdict."""
    res = VerificationResult(
        verification_id="v1", run_id="r1", target_id="TARGET-01", target_version="1.0.0",
        asvs_id="v5.0.0-15.2.1", test_id="t1", status=VerificationStatus.PASS,
        adapter_name="sca", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
        reason="No CVEs found"
    )

    verdict = evaluate_independent_oracle(
        asvs_id=res.asvs_id,
        primary_result=res,
        target_context={"dependencies": []}
    )

    assert verdict.is_evaluated is True
    assert verdict.primary_status == VerificationStatus.PASS


def test_reg05_oracle_mismatch_blocks():
    """REG-05: Disagreement between primary adapter and independent oracle blocks release with HOLD."""
    # Primary adapter claimed PASS
    res = VerificationResult(
        verification_id="v1", run_id="r1", target_id="TARGET-01", target_version="1.0.0",
        asvs_id="v5.0.0-15.2.1", test_id="t1", status=VerificationStatus.PASS,
        adapter_name="sca", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
        reason="Claimed clean"
    )

    # Oracle evaluated as FAIL (e.g. found vulnerable package in target context)
    target_context = {
        "dependencies": [{"name": "urllib3", "version": "1.26.4", "ecosystem": "PyPI"}]
    }
    verdict = evaluate_independent_oracle(
        asvs_id=res.asvs_id,
        primary_result=res,
        target_context=target_context
    )

    profile = TargetProfile(
        profile_name="level-1",
        target_id="TARGET-01",
        target_version="1.0.0",
        mandatory_requirements=["v5.0.0-15.2.1"]
    )

    decision, rationale, exit_code = evaluate_release_gate(
        target_profile=profile,
        findings=[res],
        oracle_verdicts=[verdict],
        evidence_valid=True,
        anchor_valid=True,
        scan_status="SUCCESS",
        execution_errors=[]
    )

    assert verdict.is_mismatch is True
    assert decision == "HOLD"
    assert exit_code == 2
    assert "Oracle disagreement" in rationale
