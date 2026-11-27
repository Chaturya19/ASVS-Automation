"""
CYBER-64: Unit Tests for Requirement Traceability Engine
Validates bidirectional traceability, hash integrity, and NT-3 protection against untraceable findings.
"""

import pytest
from verifier.requirements.registry import RequirementRegistry
from verifier.core.traceability import TraceabilityEngine
from verifier.core.models import VerificationFinding, VerificationStatus


@pytest.fixture
def registry():
    return RequirementRegistry()


@pytest.fixture
def traceability(registry):
    return TraceabilityEngine(registry)


def test_valid_traceable_finding(traceability):
    finding = VerificationFinding(
        finding_id="FIND-001",
        run_id="RUN-2026-001",
        correlation_id="CORR-ABC-123",
        app_id="APP-REF-01",
        app_version="1.0.0",
        requirement_id="REQ-AUTH-001",
        test_id="TEST-DYN-AUTH-001",
        status=VerificationStatus.PASS,
        reason="Authorization token validated successfully",
        expected_result={"status_code": 200},
        observed_result={"status_code": 200},
    )
    is_valid, reason = traceability.validate_traceability(finding)
    assert is_valid is True
    assert reason is None

    enforced = traceability.enforce_traceability(finding)
    assert enforced.status == VerificationStatus.PASS


def test_untraceable_finding_missing_req_id(traceability):
    """NT-3: Finding lacking requirement_id must be rejected and held."""
    finding = VerificationFinding(
        finding_id="FIND-002",
        run_id="RUN-2026-001",
        correlation_id="CORR-ABC-123",
        app_id="APP-REF-01",
        app_version="1.0.0",
        requirement_id="",  # Missing requirement_id!
        test_id="TEST-DYN-AUTH-001",
        status=VerificationStatus.PASS,
        reason="Claimed pass without requirement linkage",
        expected_result={"status_code": 200},
        observed_result={"status_code": 200},
    )
    is_valid, reason = traceability.validate_traceability(finding)
    assert is_valid is False
    assert "lacks requirement_id" in reason

    enforced = traceability.enforce_traceability(finding)
    assert enforced.status == VerificationStatus.HOLD
    assert "TRACEABILITY VIOLATION" in enforced.reason


def test_untraceable_finding_unknown_req_id(traceability):
    """NT-3: Finding with unknown requirement_id must be rejected and held."""
    finding = VerificationFinding(
        finding_id="FIND-003",
        run_id="RUN-2026-001",
        correlation_id="CORR-ABC-123",
        app_id="APP-REF-01",
        app_version="1.0.0",
        requirement_id="REQ-NON-EXISTENT-999",  # Not in registry!
        test_id="TEST-DYN-AUTH-001",
        status=VerificationStatus.PASS,
        reason="Arbitrary finding not grounded in registry",
        expected_result={},
        observed_result={},
    )
    is_valid, reason = traceability.validate_traceability(finding)
    assert is_valid is False
    assert "not found in authoritative registry" in reason

    enforced = traceability.enforce_traceability(finding)
    assert enforced.status == VerificationStatus.HOLD


def test_tampered_evidence_hash_rejection(traceability):
    """Ensure tampering with finding evidence invalidates hash."""
    finding = VerificationFinding(
        finding_id="FIND-004",
        run_id="RUN-2026-001",
        correlation_id="CORR-ABC-123",
        app_id="APP-REF-01",
        app_version="1.0.0",
        requirement_id="REQ-AUTH-001",
        test_id="TEST-DYN-AUTH-001",
        status=VerificationStatus.PASS,
        reason="Original result",
        expected_result={"status_code": 200},
        observed_result={"status_code": 200},
    )
    # Manually tamper with the evidence hash
    finding.evidence_hash = "deadbeef00000000000000000000000000000000000000000000000000000000"
    is_valid, reason = traceability.validate_traceability(finding)
    assert is_valid is False
    assert "Evidence hash mismatch" in reason
