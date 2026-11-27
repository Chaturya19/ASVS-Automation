"""
CYBER-64: Dynamic KPI & Metrics Regression Tests
Software Modelling & DevOps Specialization

Tests:
  - REG-18: Dynamic KPI calculation across findings
  - REG-19: Benchmark error rate calculation
"""

from verifier.contracts import VerificationResult, VerificationStatus, AdapterState
from verifier.kpi import calculate_verification_kpis


def test_reg18_dynamic_kpi_calculation():
    """REG-18: Verification KPIs are computed dynamically from real findings."""
    findings = [
        VerificationResult(
            verification_id="v1", run_id="r1", target_id="T1", target_version="1.0",
            asvs_id="v5.0.0-15.2.1", test_id="t1", status=VerificationStatus.PASS,
            adapter_name="sca", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
            reason="Pass", duration_ms=100.0
        ),
        VerificationResult(
            verification_id="v2", run_id="r1", target_id="T1", target_version="1.0",
            asvs_id="v5.0.0-2.1.1", test_id="t2", status=VerificationStatus.FAIL,
            adapter_name="sast", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
            reason="Fail", duration_ms=150.0
        ),
        VerificationResult(
            verification_id="v3", run_id="r1", target_id="T1", target_version="1.0",
            asvs_id="v5.0.0-8.1.1", test_id="t3", status=VerificationStatus.UNVERIFIABLE,
            adapter_name="dast", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
            reason="Unverifiable", duration_ms=50.0
        )
    ]

    kpis = calculate_verification_kpis(findings, total_asvs_requirements=10)

    assert kpis["total_evaluated"] == 3
    assert kpis["pass_count"] == 1
    assert kpis["fail_count"] == 1
    assert kpis["unverifiable_count"] == 1
    assert kpis["coverage_percentage"] == 30.0
    assert kpis["pass_rate"] == 33.33
    assert kpis["violation_rate"] == 33.33
    assert kpis["unverifiable_rate"] == 33.33
    assert kpis["average_duration_ms"] == 100.0


def test_reg19_benchmark_error_rate_calculation():
    """REG-19: Benchmark error rate accurately reflects ratio of scanner exceptions."""
    findings = [
        VerificationResult(
            verification_id="v1", run_id="r1", target_id="T1", target_version="1.0",
            asvs_id="v5.0.0-15.2.1", test_id="t1", status=VerificationStatus.PASS,
            adapter_name="sca", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
            reason="Pass"
        ),
        VerificationResult(
            verification_id="v2", run_id="r1", target_id="T1", target_version="1.0",
            asvs_id="v5.0.0-2.1.1", test_id="t2", status=VerificationStatus.ERROR,
            adapter_name="sast", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
            reason="Parser error"
        )
    ]

    kpis = calculate_verification_kpis(findings)
    assert kpis["benchmark_error_rate"] == 50.0
