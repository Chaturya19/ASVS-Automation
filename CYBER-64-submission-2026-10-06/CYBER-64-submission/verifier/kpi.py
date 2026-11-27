"""
CYBER-64: Dynamic Verification KPI & Benchmark Metrics Engine
Software Modelling & DevOps Specialization

Computes live quantitative metrics across verification runs:
  - Coverage percentage relative to authoritative catalog
  - Strict pass/fail/unverifiable ratios
  - Benchmark error rate
  - Average execution latency
Fulfills REG-18, REG-19.
"""

from typing import Dict, Any, List
from verifier.contracts import VerificationResult, VerificationStatus


def calculate_verification_kpis(
    findings: List[VerificationResult],
    total_asvs_requirements: int = 33
) -> Dict[str, Any]:
    """Dynamically computes all quantitative KPIs from live findings without static hardcoding."""
    total = len(findings)
    if total == 0:
        return {
            "total_evaluated": 0,
            "pass_count": 0,
            "fail_count": 0,
            "unverifiable_count": 0,
            "error_count": 0,
            "coverage_percentage": 0.0,
            "pass_rate": 0.0,
            "violation_rate": 0.0,
            "unverifiable_rate": 0.0,
            "benchmark_error_rate": 0.0,
            "average_duration_ms": 0.0
        }

    pass_count = sum(1 for f in findings if f.status == VerificationStatus.PASS)
    fail_count = sum(1 for f in findings if f.status == VerificationStatus.FAIL)
    unverif_count = sum(1 for f in findings if f.status == VerificationStatus.UNVERIFIABLE)
    error_count = sum(1 for f in findings if f.status == VerificationStatus.ERROR)

    total_duration = sum(f.duration_ms for f in findings)
    avg_duration = round(total_duration / total, 2)

    coverage_pct = round((total / max(total_asvs_requirements, 1)) * 100.0, 2)
    pass_rate = round((pass_count / total) * 100.0, 2)
    violation_rate = round((fail_count / total) * 100.0, 2)
    unverif_rate = round((unverif_count / total) * 100.0, 2)
    error_rate = round((error_count / total) * 100.0, 2)

    return {
        "total_evaluated": total,
        "pass_count": pass_count,
        "fail_count": fail_count,
        "unverifiable_count": unverif_count,
        "error_count": error_count,
        "coverage_percentage": coverage_pct,
        "pass_rate": pass_rate,
        "violation_rate": violation_rate,
        "unverifiable_rate": unverif_rate,
        "benchmark_error_rate": error_rate,
        "average_duration_ms": avg_duration
    }
