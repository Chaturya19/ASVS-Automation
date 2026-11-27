"""
CYBER-64: Generate Phase 1 Evidence Records
Produces EVID-REG-SCHEMA and EVID-TRACEABILITY-GRAPH.
"""

import sys
from pathlib import Path
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from verifier.requirements.registry import RequirementRegistry
from verifier.core.traceability import TraceabilityEngine
from verifier.core.evidence import EvidenceVault
from verifier.core.models import VerificationFinding, VerificationStatus


def main():
    registry = RequirementRegistry()
    vault = EvidenceVault()

    # 1. Record Requirement Registry Evidence
    req_dicts = [r.to_dict() for r in registry.get_all()]
    vault.record_evidence(
        evidence_id="EVID-REG-SCHEMA",
        operation="Requirements Freeze & Schema Validation",
        phase="PHASE 1",
        metadata={
            "standard": registry.metadata.get("standard"),
            "version": registry.metadata.get("version"),
            "total_requirements": registry.count(),
            "automatable_count": registry.count_automatable(),
            "unautomatable_count": len(registry.get_unautomatable()),
            "automatable_ratio": registry.get_automatable_ratio(),
        },
        findings=req_dicts,
        kpi_metrics={"KPI-1_automatable_ratio": registry.get_automatable_ratio()},
    )
    print("Generated evidence/EVID-REG-SCHEMA.json")

    # 2. Record Traceability Graph Evidence
    sample_finding = VerificationFinding(
        finding_id="FIND-TRACE-001",
        run_id="RUN-PHASE-1",
        correlation_id="CORR-PHASE-1",
        app_id="APP-REF-01",
        app_version="1.0.0",
        requirement_id="REQ-AUTH-001",
        test_id="TEST-DYN-AUTH-001",
        status=VerificationStatus.PASS,
        reason="Bidirectional traceability link confirmed",
        expected_result={"status_code": 200},
        observed_result={"status_code": 200},
    )
    traceability = TraceabilityEngine(registry)
    is_valid, _ = traceability.validate_traceability(sample_finding)

    vault.record_evidence(
        evidence_id="EVID-TRACEABILITY-GRAPH",
        operation="Traceability Graph & NT-3 Contract Validation",
        phase="PHASE 1",
        metadata={
            "traceability_status": "ACTIVE_ENFORCEMENT",
            "untraceable_behavior": "ROUTE_TO_HOLD",
            "sample_validated": is_valid,
        },
        findings=[sample_finding.to_dict()],
    )
    print("Generated evidence/EVID-TRACEABILITY-GRAPH.json")


if __name__ == "__main__":
    main()
