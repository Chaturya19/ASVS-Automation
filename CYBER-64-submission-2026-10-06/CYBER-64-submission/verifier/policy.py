"""
CYBER-64: Central Fail-Closed Policy Engine & CI/CD Gating
Software Modelling & DevOps Specialization

Enforces the Fail-Closed Result Aggregation Invariant:
  ALLOW (exit code 0) only when all mandatory requirements have verified PASS results
  from PRODUCTION_VALIDATED adapters with valid evidence.

  HOLD (exit code 2) on missing evidence, unverifiables, pending applicability,
  incomplete scans, adapter immaturity, or oracle mismatches.

  BLOCK (exit code 1) on confirmed security failures, conflicting findings,
  tampered evidence, or broken trust-boundary anchors.

  ERROR (exit code 3) on engine crashes or unhandled scanner execution errors.
"""

from typing import List, Dict, Any, Tuple, Optional
from verifier.contracts import (
    VerificationResult,
    VerificationStatus,
    PipelineDecision,
    Severity,
    AdapterState,
    ApplicabilityStatus,
    OracleVerdict
)


class PolicyEvaluationResult:
    def __init__(
        self,
        decision: PipelineDecision,
        rationale: str,
        exit_code: int,
        metrics: Dict[str, int],
        blocking_reasons: List[str]
    ):
        self.decision = decision
        self.rationale = rationale
        self.exit_code = exit_code
        self.metrics = metrics
        self.blocking_reasons = blocking_reasons

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision.value,
            "rationale": self.rationale,
            "exit_code": self.exit_code,
            "metrics": self.metrics,
            "blocking_reasons": self.blocking_reasons
        }


class PolicyEngine:
    """
    Central, versioned release gate policy engine.
    """

    def __init__(self, policy_name: str = "DEFAULT_OWASP_ASVS_GATE", version: str = "5.0.0"):
        self.policy_name = policy_name
        self.version = version

    def evaluate_release_gate(
        self,
        mandatory_requirement_ids: List[str],
        findings: List[VerificationResult],
        oracle_verdicts: List[OracleVerdict],
        evidence_valid: bool = True,
        anchor_valid: bool = True,
        scan_status: str = "COMPLETE",
        execution_errors: Optional[List[str]] = None
    ) -> PolicyEvaluationResult:
        errors_list = execution_errors or []
        blocking_reasons = []

        metrics = {
            "total_evaluated": len(findings),
            "PASS": sum(1 for f in findings if f.status == VerificationStatus.PASS),
            "FAIL": sum(1 for f in findings if f.status == VerificationStatus.FAIL),
            "UNVERIFIABLE": sum(1 for f in findings if f.status == VerificationStatus.UNVERIFIABLE),
            "ERROR": sum(1 for f in findings if f.status == VerificationStatus.ERROR),
            "HOLD": 0
        }

        # 1. Engine / Infrastructure Execution Failure -> ERROR (Exit 3)
        if errors_list or scan_status in ("FAILED", "CRASHED"):
            err_msg = f"Verifier execution failure: {'; '.join(errors_list) if errors_list else scan_status}"
            return PolicyEvaluationResult(
                decision=PipelineDecision.ERROR,
                rationale=err_msg,
                exit_code=3,
                metrics=metrics,
                blocking_reasons=[err_msg]
            )

        # 2. Evidence or Trust-Boundary Anchor Failure -> BLOCK (Exit 1)
        if not evidence_valid:
            reason = "Evidence vault integrity failure: signature invalid, hash mismatch, or chain broken."
            blocking_reasons.append(reason)
            return PolicyEvaluationResult(
                decision=PipelineDecision.BLOCK,
                rationale=reason,
                exit_code=1,
                metrics=metrics,
                blocking_reasons=blocking_reasons
            )
        if not anchor_valid:
            reason = "External trust-boundary anchor mismatch: evidence ledger truncation or rollback detected."
            blocking_reasons.append(reason)
            return PolicyEvaluationResult(
                decision=PipelineDecision.BLOCK,
                rationale=reason,
                exit_code=1,
                metrics=metrics,
                blocking_reasons=blocking_reasons
            )

        # 3. Individual Requirement-Level Errors -> HOLD (Exit 2)
        requirement_errors = [f for f in findings if f.status == VerificationStatus.ERROR]
        if requirement_errors:
            reason = f"Scanner execution errors on {len(requirement_errors)} requirements. Release held."
            blocking_reasons.append(reason)
            return PolicyEvaluationResult(
                decision=PipelineDecision.HOLD,
                rationale=reason,
                exit_code=2,
                metrics=metrics,
                blocking_reasons=blocking_reasons
            )

        # 4. Incomplete or Timed-out Scan -> HOLD (Exit 2)
        if scan_status in ("PARTIAL", "TIMED_OUT"):
            reason = f"Verification scan status was {scan_status}. Incomplete scans cannot satisfy release policy."
            blocking_reasons.append(reason)
            return PolicyEvaluationResult(
                decision=PipelineDecision.HOLD,
                rationale=reason,
                exit_code=2,
                metrics=metrics,
                blocking_reasons=blocking_reasons
            )

        # 5. Duplicate or Conflicting Findings -> BLOCK (Exit 1)
        seen_statuses: Dict[str, VerificationStatus] = {}
        conflicts = []
        for f in findings:
            if f.asvs_id in seen_statuses:
                if seen_statuses[f.asvs_id] != f.status:
                    conflicts.append(f"{f.asvs_id}: {seen_statuses[f.asvs_id]} vs {f.status}")
            seen_statuses[f.asvs_id] = f.status

        if conflicts:
            reason = f"Conflicting findings detected for requirements: {', '.join(conflicts)}."
            blocking_reasons.append(reason)
            return PolicyEvaluationResult(
                decision=PipelineDecision.BLOCK,
                rationale=reason,
                exit_code=1,
                metrics=metrics,
                blocking_reasons=blocking_reasons
            )

        # 6. An empty profile is a configuration error, not a vacuous pass.
        if not mandatory_requirement_ids:
            reason = "Release profile contains no mandatory requirements; verification scope is undefined."
            blocking_reasons.append(reason)
            return PolicyEvaluationResult(
                decision=PipelineDecision.HOLD,
                rationale=reason,
                exit_code=2,
                metrics=metrics,
                blocking_reasons=blocking_reasons
            )

        # 7. Mandatory Profile Completeness & Missing Results -> HOLD (Exit 2)
        missing_mandatory = [req_id for req_id in mandatory_requirement_ids if req_id not in seen_statuses]
        if missing_mandatory:
            reason = f"Mandatory profile requirements missing verification findings ({len(missing_mandatory)} missing)."
            blocking_reasons.append(reason)
            return PolicyEvaluationResult(
                decision=PipelineDecision.HOLD,
                rationale=reason,
                exit_code=2,
                metrics=metrics,
                blocking_reasons=blocking_reasons
            )

        # 8. Pending Applicability -> HOLD (Exit 2)
        pending_apps = [f for f in findings if f.applicability == ApplicabilityStatus.PENDING_DETERMINATION]
        if pending_apps:
            reason = f"Requirements pending applicability determination ({len(pending_apps)} pending). Scope incomplete."
            blocking_reasons.append(reason)
            return PolicyEvaluationResult(
                decision=PipelineDecision.HOLD,
                rationale=reason,
                exit_code=2,
                metrics=metrics,
                blocking_reasons=blocking_reasons
            )

        # 9. Adapter Maturity Enforcement -> HOLD (Exit 2)
        immature_passes = [
            f for f in findings
            if f.status == VerificationStatus.PASS and f.adapter_state != AdapterState.PRODUCTION_VALIDATED
        ]
        if immature_passes:
            reason = f"Immature adapter: Passing results emitted by non-validated adapters ({len(immature_passes)} findings). Reclassified as UNVERIFIABLE."
            blocking_reasons.append(reason)
            return PolicyEvaluationResult(
                decision=PipelineDecision.HOLD,
                rationale=reason,
                exit_code=2,
                metrics=metrics,
                blocking_reasons=blocking_reasons
            )

        # 10. Oracle Disagreements -> HOLD (Exit 2)
        mismatches = [v for v in oracle_verdicts if v.is_mismatch]
        if mismatches:
            reason = f"Oracle disagreement / mismatch detected on {len(mismatches)} requirements ({', '.join(v.asvs_id for v in mismatches)}). Manual review required."
            blocking_reasons.append(reason)
            return PolicyEvaluationResult(
                decision=PipelineDecision.HOLD,
                rationale=reason,
                exit_code=2,
                metrics=metrics,
                blocking_reasons=blocking_reasons
            )


        # 11. Confirmed Security Violations (FAIL) -> BLOCK (Exit 1)
        critical_fails = [f for f in findings if f.status == VerificationStatus.FAIL and f.severity == Severity.CRITICAL]
        if critical_fails:
            reason = f"Critical ASVS violations detected ({len(critical_fails)} critical failed). Release blocked."
            blocking_reasons.append(reason)
            return PolicyEvaluationResult(
                decision=PipelineDecision.BLOCK,
                rationale=reason,
                exit_code=1,
                metrics=metrics,
                blocking_reasons=blocking_reasons
            )

        all_fails = [f for f in findings if f.status == VerificationStatus.FAIL]
        if all_fails:
            reason = f"Security violations detected ({len(all_fails)} requirements failed). Release blocked."
            blocking_reasons.append(reason)
            return PolicyEvaluationResult(
                decision=PipelineDecision.BLOCK,
                rationale=reason,
                exit_code=1,
                metrics=metrics,
                blocking_reasons=blocking_reasons
            )

        # 12. Unverifiable Mandatory Requirements -> HOLD (Exit 2)
        unverifiables = [f for f in findings if f.status == VerificationStatus.UNVERIFIABLE and f.policy_mandatory]
        if unverifiables:
            reason = f"Mandatory requirements lack verifiable evidence ({len(unverifiables)} UNVERIFIABLE). Manual sign-off required."
            blocking_reasons.append(reason)
            return PolicyEvaluationResult(
                decision=PipelineDecision.HOLD,
                rationale=reason,
                exit_code=2,
                metrics=metrics,
                blocking_reasons=blocking_reasons
            )

        # 13. Every mandatory PASS needs a committed evidence reference.
        # A global `evidence_valid=True` flag cannot substitute for per-finding evidence.
        missing_evidence = [
            f.asvs_id for f in findings
            if f.asvs_id in mandatory_requirement_ids
            and f.status == VerificationStatus.PASS
            and not f.raw_evidence_ref
        ]
        if missing_evidence:
            reason = (
                "Mandatory PASS findings are missing committed evidence references: "
                + ", ".join(sorted(set(missing_evidence)))
            )
            blocking_reasons.append(reason)
            return PolicyEvaluationResult(
                decision=PipelineDecision.HOLD,
                rationale=reason,
                exit_code=2,
                metrics=metrics,
                blocking_reasons=blocking_reasons
            )

        # 14. Every mandatory PASS needs a completed independent oracle verdict.
        oracle_by_id = {v.asvs_id: v for v in oracle_verdicts}
        missing_oracle = [
            f.asvs_id for f in findings
            if f.asvs_id in mandatory_requirement_ids
            and f.status == VerificationStatus.PASS
            and (f.asvs_id not in oracle_by_id or not oracle_by_id[f.asvs_id].is_evaluated)
        ]
        if missing_oracle:
            reason = (
                "Mandatory PASS findings lack an evaluated independent oracle verdict: "
                + ", ".join(sorted(set(missing_oracle)))
            )
            blocking_reasons.append(reason)
            return PolicyEvaluationResult(
                decision=PipelineDecision.HOLD,
                rationale=reason,
                exit_code=2,
                metrics=metrics,
                blocking_reasons=blocking_reasons
            )

        # 15. Strict Conformance -> ALLOW (Exit 0)
        return PolicyEvaluationResult(
            decision=PipelineDecision.ALLOW,
            rationale="All mandatory profile requirements verified with conforming evidence from validated adapters.",
            exit_code=0,
            metrics=metrics,
            blocking_reasons=[]
        )


def evaluate_release_gate(
    target_profile: Any,
    findings: List[VerificationResult],
    oracle_verdicts: Optional[List[OracleVerdict]] = None,
    evidence_valid: bool = True,
    anchor_valid: bool = True,
    scan_status: str = "COMPLETE",
    execution_errors: Optional[List[str]] = None
) -> Tuple[str, str, int]:
    """
    Central convenience function invoking PolicyEngine.
    Returns: (decision_str: str, rationale: str, exit_code: int)
    """
    engine = PolicyEngine()
    if hasattr(target_profile, "mandatory_requirements"):
        mandatory_reqs = target_profile.mandatory_requirements
    elif isinstance(target_profile, list):
        mandatory_reqs = target_profile
    else:
        mandatory_reqs = []

    res = engine.evaluate_release_gate(
        mandatory_requirement_ids=mandatory_reqs,
        findings=findings,
        oracle_verdicts=oracle_verdicts or [],
        evidence_valid=evidence_valid,
        anchor_valid=anchor_valid,
        scan_status=scan_status,
        execution_errors=execution_errors
    )
    return res.decision.value, res.rationale, res.exit_code

