"""
CYBER-64: Verification Domain Contracts & Four-Tier Status Enums
Software Modelling & DevOps Specialization

Strictly separates:
  1. Capability (AUTOMATED_SUPPORTED, PARTIALLY_AUTOMATED, MANUAL_REVIEW_REQUIRED, NOT_SUPPORTED)
  2. Applicability (APPLICABLE, NOT_APPLICABLE, PENDING_DETERMINATION)
  3. Verification Result (PASS, FAIL, UNVERIFIABLE, ERROR)
  4. Pipeline Decision (ALLOW, HOLD, BLOCK, ERROR)
"""

from enum import Enum
from typing import Dict, Any, List, Optional, Literal
from pydantic import BaseModel, Field
from datetime import datetime, timezone


class VerificationCapability(str, Enum):
    AUTOMATED_SUPPORTED = "AUTOMATED_SUPPORTED"
    PARTIALLY_AUTOMATED = "PARTIALLY_AUTOMATED"
    MANUAL_REVIEW_REQUIRED = "MANUAL_REVIEW_REQUIRED"
    NOT_SUPPORTED = "NOT_SUPPORTED"


class ApplicabilityStatus(str, Enum):
    APPLICABLE = "APPLICABLE"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    PENDING_DETERMINATION = "PENDING_DETERMINATION"


class VerificationStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    UNVERIFIABLE = "UNVERIFIABLE"
    ERROR = "ERROR"


class PipelineDecision(str, Enum):
    ALLOW = "ALLOW"
    HOLD = "HOLD"
    BLOCK = "BLOCK"
    ERROR = "ERROR"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class AdapterState(str, Enum):
    PLANNED = "PLANNED"
    IMPLEMENTED = "IMPLEMENTED"
    INTEGRATION_TESTED = "INTEGRATION_TESTED"
    PRODUCTION_VALIDATED = "PRODUCTION_VALIDATED"


class TargetProfile(BaseModel):
    """Configuration profile defining required ASVS verification scope."""
    profile_name: str = "level-1"
    target_id: str = "TARGET-01"
    target_version: str = "1.0.0"
    mandatory_requirements: List[str] = Field(default_factory=list)


class VerificationResult(BaseModel):
    """Normalized finding returned by an adapter for an ASVS requirement."""

    verification_id: str
    run_id: str
    target_id: str
    target_version: str
    asvs_id: str
    test_id: str
    capability: VerificationCapability = VerificationCapability.AUTOMATED_SUPPORTED
    applicability: ApplicabilityStatus = ApplicabilityStatus.APPLICABLE
    status: VerificationStatus
    severity: Severity = Severity.MEDIUM
    confidence: Literal["CONFIRMED", "HIGH", "MEDIUM", "LOW"] = "HIGH"
    policy_mandatory: bool = True

    adapter_name: str
    adapter_version: str
    adapter_state: AdapterState = AdapterState.IMPLEMENTED
    ruleset_version: str = "1.0.0"
    execution_status: Literal["COMPLETE", "PARTIAL", "TIMED_OUT", "FAILED"] = "COMPLETE"

    reason: str
    expected_behavior: Dict[str, Any] = Field(default_factory=dict)
    observed_behavior: Dict[str, Any] = Field(default_factory=dict)
    evidence_data: Dict[str, Any] = Field(default_factory=dict)
    raw_evidence_ref: Optional[str] = None

    duration_ms: float = 0.0
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return self.model_dump()


class OracleVerdict(BaseModel):
    """Result of independent ground-truth evaluation."""
    verdict_id: str
    asvs_id: str
    is_evaluated: bool
    is_mismatch: bool
    primary_status: VerificationStatus
    oracle_status: Optional[VerificationStatus] = None
    rationale: str
    limitation: Optional[str] = None
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class EvidenceRecord(BaseModel):
    """Canonical, signed tamper-evident evidence item."""
    evidence_id: str
    run_id: str
    sequence_number: int
    target_id: str
    target_version: str
    asvs_id: str
    verification_method: str
    tool: str
    tool_version: str
    configuration_hash: str
    expected: Dict[str, Any]
    observed: Dict[str, Any]
    status: VerificationStatus
    timestamp: str
    previous_evidence_hash: str
    content_hash: str
    signature: str
    key_id: str
    signature_algorithm: str = "Ed25519"
