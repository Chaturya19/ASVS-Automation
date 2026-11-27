"""
CYBER-64: ASVS v5.0.0 Requirement-to-Verification Coverage Matrix
Software Modelling & DevOps Specialization

Tracks exact automated vs manual capability, required evidence definitions,
and adapter mappings for every ASVS requirement.
"""

from typing import Dict, Any, Optional
from asvs.registry import ASVSRegistry


class ASVSCoverageMatrix:
    """
    Verification Coverage Matrix.
    Provides verifiable boundaries: distinguishes catalog completeness from verified capability.
    """

    def __init__(self, registry: Optional[ASVSRegistry] = None):
        self.registry = registry or ASVSRegistry()

    def get_requirement_coverage(self, canonical_id: str) -> Dict[str, Any]:
        req = self.registry.get(canonical_id)
        if not req:
            raise KeyError(f"Requirement {canonical_id} not found in ASVS v5.0.0 catalog.")

        return {
            "canonical_id": req.canonical_id,
            "chapter_id": req.chapter_id,
            "chapter_name": req.chapter_name,
            "requirement_id": req.requirement_id,
            "text": req.requirement_text,
            "level": req.asvs_level,
            "verification_capability": req.verification_capability,
            "verification_method": req.verification_method,
            "supported_target_types": req.supported_target_types,
            "known_limitations": req.known_limitations,
            "is_automated": req.verification_capability == "AUTOMATED_SUPPORTED",
            "is_manual": req.verification_capability == "MANUAL_REVIEW_REQUIRED"
        }

    def get_matrix_summary(self) -> Dict[str, Any]:
        """Dynamically computes coverage distribution across the catalog."""
        reqs = self.registry.list_all()
        total = len(reqs)

        automated = sum(1 for r in reqs if r.verification_capability == "AUTOMATED_SUPPORTED")
        partially = sum(1 for r in reqs if r.verification_capability == "PARTIALLY_AUTOMATED")
        manual = sum(1 for r in reqs if r.verification_capability == "MANUAL_REVIEW_REQUIRED")
        unsupported = sum(1 for r in reqs if r.verification_capability == "NOT_SUPPORTED")

        return {
            "catalog_total": total,
            "automated_count": automated,
            "partially_automated_count": partially,
            "manual_review_count": manual,
            "unsupported_count": unsupported,
            "automated_ratio_pct": round((automated / total * 100), 2) if total else 0.0,
            "actionable_ratio_pct": round(((automated + partially) / total * 100), 2) if total else 0.0
        }
