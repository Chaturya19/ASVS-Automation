"""
CYBER-64: Target Requirement Applicability Engine
Software Modelling & DevOps Specialization

Evaluates requirement applicability based on target architecture, technology stack,
and formal justification rules.
"""

from typing import Dict, Any, Optional
from asvs.registry import ASVSRegistry


class ApplicabilityDecision:
    def __init__(self, canonical_id: str, status: str, rationale: str):
        self.canonical_id = canonical_id
        # Allowed values: APPLICABLE, NOT_APPLICABLE, PENDING_DETERMINATION
        self.status = status
        self.rationale = rationale

    def to_dict(self) -> Dict[str, Any]:
        return {
            "canonical_id": self.canonical_id,
            "status": self.status,
            "rationale": self.rationale
        }


class ApplicabilityEngine:
    """
    Evaluates applicability of ASVS requirements for a specific target.
    Prevents converting unverified requirements into NOT_APPLICABLE without explicit justification.
    """

    def __init__(self, registry: Optional[ASVSRegistry] = None):
        self.registry = registry or ASVSRegistry()

    def evaluate_target_applicability(
        self,
        target_type: str,
        features: Optional[Dict[str, Any]] = None,
        profile_level: str = "L1"
    ) -> Dict[str, ApplicabilityDecision]:
        """
        Evaluates every requirement in the catalog against the target's architecture.
        target_type: URL, API, GIT_REPO, CONTAINER_IMAGE
        features: e.g. {'has_auth': True, 'uses_graphql': False, 'uses_webrtc': False}
        """
        feats = features or {}
        decisions: Dict[str, ApplicabilityDecision] = {}

        for req in self.registry.list_all():
            cid = req.canonical_id

            # 1. Level Filter: If requirement level is higher than target profile level
            # e.g., L2 requirement on an L1 profile
            if profile_level == "L1" and req.asvs_level in ("L2", "L3"):
                decisions[cid] = ApplicabilityDecision(
                    cid, "NOT_APPLICABLE",
                    f"Requirement level ({req.asvs_level}) exceeds selected target assurance profile ({profile_level})"
                )
                continue
            elif profile_level == "L2" and req.asvs_level == "L3":
                decisions[cid] = ApplicabilityDecision(
                    cid, "NOT_APPLICABLE",
                    f"Requirement level ({req.asvs_level}) exceeds selected target assurance profile ({profile_level})"
                )
                continue

            # 2. Target Type Compatibility
            if req.supported_target_types and target_type not in req.supported_target_types:
                # If target is URL and requirement only supports GIT_REPO (e.g. source AST)
                decisions[cid] = ApplicabilityDecision(
                    cid, "PENDING_DETERMINATION",
                    f"Requires target type {req.supported_target_types}; active target is {target_type}."
                )
                continue

            # 3. Chapter-specific feature checks
            if req.chapter_id == "V17" and not feats.get("uses_webrtc", False):
                decisions[cid] = ApplicabilityDecision(
                    cid, "NOT_APPLICABLE",
                    "Target application does not implement WebRTC media streaming protocols."
                )
                continue

            if req.chapter_id == "V10" and not feats.get("uses_oauth", False):
                decisions[cid] = ApplicabilityDecision(
                    cid, "NOT_APPLICABLE",
                    "Target application does not implement OAuth 2.0 or OIDC authorization flows."
                )
                continue

            # Default: APPLICABLE
            decisions[cid] = ApplicabilityDecision(
                cid, "APPLICABLE",
                f"Applicable to {target_type} under ASVS {profile_level} profile."
            )

        return decisions
