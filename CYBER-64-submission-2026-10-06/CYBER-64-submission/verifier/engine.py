"""
CYBER-64: Verification Orchestrator & O4 Decision Engine
Software Modelling & DevOps Specialization
Executes static & dynamic verification, coordinates the independent oracle,
enforces the 5-state decision contract (PASS / FAIL / UNVERIFIABLE / ERROR / HOLD),
and applies no-default-pass quality gates.
"""

from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
import uuid

from verifier.core.models import VerificationFinding, VerificationStatus, Severity
from verifier.requirements.registry import RequirementRegistry
from verifier.core.traceability import TraceabilityEngine
from verifier.static_analyzer import StaticSecurityAnalyzer
from verifier.dynamic_analyzer import DynamicSecurityAnalyzer
from verifier.oracle import IndependentVerificationOracle
from verifier.core.evidence import EvidenceVault


class VerificationOrchestrator:
    """
    Coordinates end-to-end verification workflows.
    Executes O2 Baseline, O3 Continuous Verification, and O4 Explicit 5-State Evaluation.
    """

    def __init__(self, target_dir: str, test_client, evidence_vault: Optional[EvidenceVault] = None):
        self.registry = RequirementRegistry()
        self.traceability = TraceabilityEngine(self.registry)
        self.static_analyzer = StaticSecurityAnalyzer(target_dir)
        self.dynamic_analyzer = DynamicSecurityAnalyzer(test_client)
        self.oracle = IndependentVerificationOracle()
        self.vault = evidence_vault or EvidenceVault()

    def run_full_verification(
        self,
        app_id: str = "ASVS-TARGET-WORKLOAD",
        app_version: str = "1.0.0",
        run_mode: str = "O3_CONTINUOUS",
        target_url: Optional[str] = None,
        target_dir: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Executes complete verification pipeline across all registered requirements.
        Returns detailed report and gate decision.
        """
        if target_url:
            # If target_url points to built-in workload and analyzer already holds an in-process client, keep it
            if not (("127.0.0.1:8001" in target_url or "localhost:8001" in target_url) and not self.dynamic_analyzer.is_live_network):
                self.dynamic_analyzer = DynamicSecurityAnalyzer(target_url)
        if target_dir:
            self.static_analyzer = StaticSecurityAnalyzer(target_dir)

        # Pre-flight: identify the application behind the target (redirects,
        # server banner, title) and fail fast when it is unreachable — the
        # dynamic phase then reports ERROR findings instead of guessing.
        self.dynamic_analyzer.ensure_target_ready()

        run_id = f"RUN-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
        findings: List[VerificationFinding] = []

        # 1. Execute Static Analysis
        f_sec = self.static_analyzer.scan_secrets(run_id, app_id, app_version)
        f_conf1 = self.static_analyzer.scan_config(run_id, app_id, app_version)
        f_dep = self.static_analyzer.scan_dependencies(run_id, app_id, app_version)
        findings.extend([f_sec, f_conf1, f_dep])

        # 2. Execute Dynamic Analysis
        if self.dynamic_analyzer.target_error:
            # Target rejected by SSRF policy or unreachable at pre-flight:
            # no runtime control can be honestly evaluated. Fail closed with
            # explicit ERROR findings instead of probing a dead endpoint.
            findings.extend(
                self.dynamic_analyzer.synthesize_unreachable_findings(run_id, app_id, app_version)
            )
        else:
            f_auth1 = self.dynamic_analyzer.test_auth_enforcement(run_id, app_id, app_version)
            f_auth2 = self.dynamic_analyzer.test_token_signature(run_id, app_id, app_version)
            f_auth3 = self.dynamic_analyzer.test_token_revocation(run_id, app_id, app_version)
            f_ac1 = self.dynamic_analyzer.test_rbac_least_privilege(run_id, app_id, app_version)
            f_ac2 = self.dynamic_analyzer.test_path_traversal(run_id, app_id, app_version)
            f_conf2 = self.dynamic_analyzer.test_security_headers(run_id, app_id, app_version)
            f_inp1 = self.dynamic_analyzer.test_input_validation(run_id, app_id, app_version)

            # 3. Execute Unverifiable Checks (O4 Proof)
            f_unverif1 = self.dynamic_analyzer.test_hsm_key_storage(run_id, app_id, app_version)
            f_unverif2 = self.dynamic_analyzer.test_architecture_governance(run_id, app_id, app_version)
            findings.extend([f_auth1, f_auth2, f_auth3, f_ac1, f_ac2, f_conf2, f_inp1, f_unverif1, f_unverif2])

        # 4. Enforce Traceability (NT-3 Guardrail)
        verified_findings = []
        for f in findings:
            enforced = self.traceability.enforce_traceability(f)
            verified_findings.append(enforced)

        # 5. Evaluate Against Quality Gate Policy (Section 17)
        gate_decision, decision_rationale = self._evaluate_quality_gate(verified_findings)

        # 6. Synthesize Summary Counts
        counts = {
            VerificationStatus.PASS.value: sum(1 for f in verified_findings if f.status == VerificationStatus.PASS),
            VerificationStatus.FAIL.value: sum(1 for f in verified_findings if f.status == VerificationStatus.FAIL),
            VerificationStatus.UNVERIFIABLE.value: sum(1 for f in verified_findings if f.status == VerificationStatus.UNVERIFIABLE),
            VerificationStatus.HOLD.value: sum(1 for f in verified_findings if f.status == VerificationStatus.HOLD),
            VerificationStatus.ERROR.value: sum(1 for f in verified_findings if f.status == VerificationStatus.ERROR),
        }

        # 7. Record Evidence in Immutable Vault
        evidence_id = f"EVID-RUN-{run_id}"
        self.vault.record_evidence(
            evidence_id=evidence_id,
            operation="Application Security Verification Run",
            phase=run_mode,
            metadata={
                "run_id": run_id,
                "app_id": app_id,
                "app_version": app_version,
                "gate_decision": gate_decision,
                "decision_rationale": decision_rationale,
                "total_evaluated": len(verified_findings),
            },
            findings=[f.to_dict() for f in verified_findings],
            kpi_metrics=counts
        )

        return {
            "run_id": run_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "app_id": app_id,
            "app_version": app_version,
            "run_mode": run_mode,
            "gate_decision": gate_decision,  # "PASS", "HOLD", or "BLOCK"
            "decision_rationale": decision_rationale,
            "counts": counts,
            "findings": [f.to_dict() for f in verified_findings],
            "evidence_id": evidence_id,
            "target_url": self.dynamic_analyzer.target_url,
            "target_profile": dict(self.dynamic_analyzer.target_profile or {}),
            "target_error": self.dynamic_analyzer.target_error,
        }

    def _evaluate_quality_gate(self, findings: List[VerificationFinding]) -> (str, str):
        """
        Executable No-Default-Pass Gate Policy (Section 17):
          - IF critical requirement = FAIL -> BLOCK
          - IF critical requirement = UNVERIFIABLE -> HOLD / BLOCK
          - IF requirement traceability is missing -> BLOCK
          - IF any FAIL exists -> BLOCK
          - IF UNVERIFIABLE exists -> HOLD
          - IF all required pass -> PASS
        """
        fails = [f for f in findings if f.status == VerificationStatus.FAIL]
        unverifiables = [f for f in findings if f.status == VerificationStatus.UNVERIFIABLE]
        holds = [f for f in findings if f.status == VerificationStatus.HOLD]
        errors = [f for f in findings if f.status == VerificationStatus.ERROR]

        if errors:
            return "BLOCK", f"Verifier execution error encountered ({len(errors)} errors). Pipeline halted."

        if holds:
            return "HOLD", f"Traceability or authorization violation detected ({len(holds)} in HOLD). Policy review required."

        if fails:
            critical_fails = [f for f in fails if self._is_critical(f.requirement_id)]
            if critical_fails:
                return "BLOCK", f"Critical security violation detected ({len(critical_fails)} critical requirements failed). Immediate deployment block."
            return "BLOCK", f"Security violation detected ({len(fails)} requirements failed)."

        if unverifiables:
            # Critical O4 demonstration: Unverifiable never becomes pass
            return "HOLD", f"Requirements could not be mechanically verified ({len(unverifiables)} UNVERIFIABLE). Deployment held for manual review."

        return "PASS", "All verified requirements conform to graded specification."

    def _is_critical(self, req_id: str) -> bool:
        req = self.registry.get(req_id)
        return req and req.severity == Severity.CRITICAL
