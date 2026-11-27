"""
CYBER-64: Core Data Models & Verification Contracts
Dominant Specialization: Software Modelling & DevOps
Authoritative implementation of 5-state verification models, findings, and evidence.
"""

from enum import Enum
from typing import Dict, Any
from dataclasses import dataclass, field
import hashlib
import json
from datetime import datetime, timezone


class VerificationStatus(str, Enum):
    """
    Controlled 5-state output contract (Section 8 & Section 16).
    Critical rule: An unverifiable requirement must NEVER silently become PASS.
    """
    PASS = "PASS"
    FAIL = "FAIL"
    UNVERIFIABLE = "UNVERIFIABLE"
    ERROR = "ERROR"
    HOLD = "HOLD"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class VerificationType(str, Enum):
    STATIC = "static"
    DYNAMIC = "dynamic"
    HYBRID = "hybrid"
    MANUAL = "manual"


@dataclass
class Requirement:
    requirement_id: str
    category: str
    asvs_level: str
    title: str
    description: str
    verification_type: VerificationType
    automatable: bool
    severity: Severity
    test_id: str
    oracle_id: str
    evidence_required: bool
    target_component: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Requirement":
        return cls(
            requirement_id=data["requirement_id"],
            category=data.get("category", "General"),
            asvs_level=data.get("asvs_level", "L1"),
            title=data.get("title", ""),
            description=data.get("description", ""),
            verification_type=VerificationType(data.get("verification_type", "dynamic")),
            automatable=data.get("automatable", True),
            severity=Severity(data.get("severity", "medium")),
            test_id=data.get("test_id", ""),
            oracle_id=data.get("oracle_id", ""),
            evidence_required=data.get("evidence_required", True),
            target_component=data.get("target_component", "unknown"),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "requirement_id": self.requirement_id,
            "category": self.category,
            "asvs_level": self.asvs_level,
            "title": self.title,
            "description": self.description,
            "verification_type": self.verification_type.value,
            "automatable": self.automatable,
            "severity": self.severity.value,
            "test_id": self.test_id,
            "oracle_id": self.oracle_id,
            "evidence_required": self.evidence_required,
            "target_component": self.target_component,
        }


@dataclass
class VerificationFinding:
    finding_id: str
    run_id: str
    correlation_id: str
    app_id: str
    app_version: str
    requirement_id: str
    test_id: str
    status: VerificationStatus
    reason: str
    expected_result: Any
    observed_result: Any
    evidence_data: Dict[str, Any] = field(default_factory=dict)
    evidence_hash: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def __post_init__(self):
        if not self.evidence_hash:
            self.evidence_hash = self.compute_evidence_hash()

    def compute_evidence_hash(self) -> str:
        """Compute SHA-256 hash of finding content for immutable evidence record."""
        payload = {
            "finding_id": self.finding_id,
            "run_id": self.run_id,
            "app_id": self.app_id,
            "app_version": self.app_version,
            "requirement_id": self.requirement_id,
            "test_id": self.test_id,
            "status": self.status.value if isinstance(self.status, VerificationStatus) else str(self.status),
            "expected_result": self.expected_result,
            "observed_result": self.observed_result,
            "evidence_data": self.evidence_data,
        }
        serialized = json.dumps(payload, sort_keys=True)
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "run_id": self.run_id,
            "correlation_id": self.correlation_id,
            "app_id": self.app_id,
            "app_version": self.app_version,
            "requirement_id": self.requirement_id,
            "test_id": self.test_id,
            "status": self.status.value if isinstance(self.status, VerificationStatus) else str(self.status),
            "reason": self.reason,
            "expected_result": self.expected_result,
            "observed_result": self.observed_result,
            "evidence_data": self.evidence_data,
            "evidence_hash": self.evidence_hash,
            "timestamp": self.timestamp,
        }
