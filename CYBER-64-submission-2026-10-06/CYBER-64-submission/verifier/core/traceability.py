"""
CYBER-64: Requirement Traceability Engine
Software Modelling & DevOps Specialization
Enforces unbroken bidirectional traceability:
Application -> Version -> Requirement -> Verification Method -> Test -> Expected Result -> Observed Result -> Decision -> Evidence.
Fulfills Section 14 and NT-3 mandatory negative test protection.
"""

from typing import Tuple, Optional
from verifier.core.models import VerificationFinding, VerificationStatus
from verifier.requirements.registry import RequirementRegistry


class TraceabilityEngine:
    """
    Validates finding traceability against the authoritative RequirementRegistry.
    Guarantees that untraceable findings cannot silently become accepted PASS evidence.
    """

    def __init__(self, registry: RequirementRegistry):
        self.registry = registry

    def validate_traceability(self, finding: VerificationFinding) -> Tuple[bool, Optional[str]]:
        """
        Validates whether a finding has complete and legitimate requirement traceability.
        Returns (is_valid, rejection_reason).
        """
        # 1. Check requirement ID presence
        if not finding.requirement_id or finding.requirement_id.strip() == "":
            return False, "Finding lacks requirement_id (untraceable)"

        # 2. Check if requirement exists in authoritative registry
        req = self.registry.get(finding.requirement_id)
        if not req:
            return False, f"Requirement ID '{finding.requirement_id}' not found in authoritative registry"

        # 3. Check test ID presence
        if not finding.test_id or finding.test_id.strip() == "":
            return False, f"Finding for requirement '{finding.requirement_id}' lacks test_id"

        # 4. Check application provenance
        if not finding.app_id or not finding.app_version:
            return False, "Finding lacks application provenance (app_id or app_version missing)"

        # 5. Check run and correlation IDs
        if not finding.run_id or not finding.correlation_id:
            return False, "Finding lacks execution tracking (run_id or correlation_id missing)"

        # 6. Check evidence hash integrity
        expected_hash = finding.compute_evidence_hash()
        if finding.evidence_hash != expected_hash:
            return False, f"Evidence hash mismatch (tampered or corrupted evidence): expected {expected_hash}, got {finding.evidence_hash}"

        return True, None

    def enforce_traceability(self, finding: VerificationFinding) -> VerificationFinding:
        """
        Enforces NT-3 policy: If a finding is untraceable, it MUST NOT silently become accepted evidence.
        It is immediately routed to HOLD or UNVERIFIABLE with an explicit audit trail.
        """
        is_valid, reason = self.validate_traceability(finding)
        if not is_valid:
            # Overwrite status: NEVER allow an untraceable finding to remain PASS
            finding.status = VerificationStatus.HOLD
            finding.reason = f"TRACEABILITY VIOLATION: {reason}. Routed to HOLD per NT-3 contract."
            finding.evidence_data["traceability_failure"] = True
            finding.evidence_data["rejection_reason"] = reason
            finding.evidence_hash = finding.compute_evidence_hash()

        return finding
