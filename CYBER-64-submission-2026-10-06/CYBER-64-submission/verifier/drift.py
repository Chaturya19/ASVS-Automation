"""
CYBER-64: Version-to-Version Security Drift Engine
Software Modelling & DevOps Specialization

Compares verification results across software releases/commits to detect:
  - Security regressions (previously passing controls that now fail)
  - Remediations (previously failing controls now verified passing)
  - Verification coverage changes (controls moving to/from UNVERIFIABLE)
  - Fulfills Section 30 & Acceptance Criterion AC-T
"""

from typing import Dict, Any, Optional
from database.db import DatabaseManager


class SecurityDriftEngine:
    """Calculates granular security drift between two verification runs."""

    def __init__(self, db: Optional[DatabaseManager] = None):
        self.db = db or DatabaseManager()

    def compare_runs(self, base_run_id: str, target_run_id: str) -> Dict[str, Any]:
        """
        Analyzes drift between base_run_id and target_run_id.
        Returns detailed delta report.
        """
        base_findings = self.db.list_findings_for_run(base_run_id)
        target_findings = self.db.list_findings_for_run(target_run_id)

        base_map = {f["asvs_id"]: f for f in base_findings}
        target_map = {f["asvs_id"]: f for f in target_findings}

        regressions = []
        fixed = []
        coverage_drift = []
        unchanged = []

        all_asvs_ids = set(base_map.keys()).union(set(target_map.keys()))

        for asvs_id in sorted(all_asvs_ids):
            base_f = base_map.get(asvs_id)
            target_f = target_map.get(asvs_id)

            if not base_f and target_f:
                if target_f["status"] == "FAIL":
                    regressions.append({
                        "asvs_id": asvs_id,
                        "type": "NEW_VIOLATION",
                        "severity": target_f["severity"],
                        "reason": target_f["reason"]
                    })
                continue

            if base_f and not target_f:
                coverage_drift.append({
                    "asvs_id": asvs_id,
                    "type": "OMITTED_FROM_TARGET",
                    "previous_status": base_f["status"]
                })
                continue

            # Both runs evaluated this control
            b_stat = base_f["status"]
            t_stat = target_f["status"]

            if b_stat == "PASS" and t_stat in ("FAIL", "ERROR"):
                regressions.append({
                    "asvs_id": asvs_id,
                    "type": "SECURITY_REGRESSION",
                    "previous_status": b_stat,
                    "current_status": t_stat,
                    "severity": target_f["severity"],
                    "reason": target_f["reason"]
                })
            elif b_stat in ("FAIL", "ERROR") and t_stat == "PASS":
                fixed.append({
                    "asvs_id": asvs_id,
                    "type": "SECURITY_REMEDIATION",
                    "previous_status": b_stat,
                    "current_status": t_stat,
                    "reason": target_f["reason"]
                })
            elif b_stat != t_stat:
                coverage_drift.append({
                    "asvs_id": asvs_id,
                    "type": "STATUS_CHANGED",
                    "previous_status": b_stat,
                    "current_status": t_stat
                })
            else:
                unchanged.append(asvs_id)

        has_drift = bool(regressions or fixed or coverage_drift)

        return {
            "base_run_id": base_run_id,
            "target_run_id": target_run_id,
            "has_drift": has_drift,
            "regression_count": len(regressions),
            "remediation_count": len(fixed),
            "coverage_drift_count": len(coverage_drift),
            "unchanged_count": len(unchanged),
            "regressions": regressions,
            "remediations": fixed,
            "coverage_drift": coverage_drift
        }
