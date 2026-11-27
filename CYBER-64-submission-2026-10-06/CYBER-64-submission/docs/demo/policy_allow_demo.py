"""POLICY-LEVEL DEMONSTRATION - not a live workload scan.

Demonstrates release-gate rule 15 (verifier/policy.py): ALLOW / exit 0 is
reachable ONLY when every mandatory requirement is PASS with a committed
evidence reference and an evaluated independent oracle verdict.

Finding sets here are CONSTRUCTED for the policy demonstration, using the same
idiom as tests/test_release_gate.py. The live-scan verdicts for this codebase
(HOLD/BLOCK) are captured separately in logs 04-08.
"""
import sys
from verifier.contracts import (
    VerificationResult, VerificationStatus, TargetProfile,
    AdapterState, OracleVerdict
)
from verifier.policy import evaluate_release_gate

profile = TargetProfile(
    profile_name="level-1",
    target_id="DEMO-TARGET",
    target_version="1.0.0",
    mandatory_requirements=["v5.0.0-15.2.1", "v5.0.0-2.1.1"],
)


def finding(vid, asvs_id, status, evidence_ref="evidence/demo-evid.json"):
    return VerificationResult(
        verification_id=vid, run_id="DEMO-RUN", target_id="DEMO-TARGET",
        target_version="1.0.0", asvs_id=asvs_id, test_id=f"test-{vid}",
        status=status, adapter_name="sast", adapter_version="1.0",
        adapter_state=AdapterState.PRODUCTION_VALIDATED, reason="conforming",
        raw_evidence_ref=evidence_ref,
    )


def oracle(asvs_id, status):
    return OracleVerdict(
        verdict_id=f"ov-{asvs_id}", asvs_id=asvs_id, is_evaluated=True,
        is_mismatch=False, primary_status=status, rationale="independent oracle concurs",
    )


findings = [finding("v1", "v5.0.0-15.2.1", VerificationStatus.PASS),
            finding("v2", "v5.0.0-2.1.1", VerificationStatus.PASS)]
verdicts = [oracle("v5.0.0-15.2.1", VerificationStatus.PASS),
            oracle("v5.0.0-2.1.1", VerificationStatus.PASS)]

decision, rationale, exit_code = evaluate_release_gate(
    target_profile=profile, findings=findings, oracle_verdicts=verdicts,
    evidence_valid=True, anchor_valid=True, scan_status="SUCCESS", execution_errors=[],
)
print(f"[fully conforming set]      decision={decision}  exit_code={exit_code}")
print(f"  rationale: {rationale}")
assert (decision, exit_code) == ("ALLOW", 0), "expected ALLOW exit 0"

findings[1].raw_evidence_ref = None  # remove committed evidence reference
decision, rationale, exit_code = evaluate_release_gate(
    target_profile=profile, findings=findings, oracle_verdicts=verdicts,
    evidence_valid=True, anchor_valid=True, scan_status="SUCCESS", execution_errors=[],
)
print(f"\n[same set minus 1 evidence ref] decision={decision}  exit_code={exit_code}")
print(f"  rationale: {rationale}")
assert decision == "HOLD" and exit_code == 2, "expected HOLD exit 2"

print("\nRESULT: gate policy grants ALLOW (exit 0) strictly on complete conforming")
print("evidence, and reverts to HOLD (exit 2) the moment one evidence reference is")
print("missing - fail-closed by construction.")
