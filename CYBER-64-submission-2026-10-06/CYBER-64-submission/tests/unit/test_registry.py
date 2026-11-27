"""
CYBER-64: Unit Tests for Requirement Registry
Validates schema compliance, automatable counts, levels, and query capabilities.
"""

from verifier.requirements.registry import RequirementRegistry
from verifier.core.models import VerificationType, Severity


def test_registry_loading():
    registry = RequirementRegistry()
    assert registry.count() >= 10, "Registry must contain at least 10 graded requirements"
    assert "Automating Application Security Verification" in registry.metadata["project_title"]


def test_registry_automatable_ratio():
    registry = RequirementRegistry()
    total = registry.count()
    automatable = registry.count_automatable()
    unautomatable = len(registry.get_unautomatable())

    assert total == automatable + unautomatable
    assert automatable >= 8, "Expected majority of requirements to be automatable"
    assert unautomatable >= 2, "Must include at least 2 non-automatable/unverifiable requirements for O4 evaluation"

    ratio = registry.get_automatable_ratio()
    assert 0.70 <= ratio <= 0.90, f"Expected automatable ratio between 70% and 90%, got {ratio}"


def test_registry_lookup_and_fields():
    registry = RequirementRegistry()
    req = registry.get("REQ-AUTH-001")
    assert req is not None
    assert req.asvs_level == "L1"
    assert req.severity == Severity.CRITICAL
    assert req.test_id == "TEST-DYN-AUTH-001"
    assert req.oracle_id == "ORACLE-AUTH-001"
    assert req.automatable is True


def test_unverifiable_requirement_flags():
    registry = RequirementRegistry()
    req_hsm = registry.get("REQ-UNVERIF-001")
    assert req_hsm is not None
    assert req_hsm.automatable is False
    assert req_hsm.asvs_level == "L3"

    req_audit = registry.get("REQ-UNVERIF-002")
    assert req_audit is not None
    assert req_audit.automatable is False
    assert req_audit.verification_type == VerificationType.MANUAL
