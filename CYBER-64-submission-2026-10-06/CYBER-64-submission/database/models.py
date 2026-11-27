"""
CYBER-64: Database Domain Models
Software Modelling & DevOps Specialization

Defines relational entities for targets, runs, findings, signed evidence, and users.
"""

from typing import Optional
from datetime import datetime, timezone
from pydantic import BaseModel, Field


class TargetModel(BaseModel):
    target_id: str
    name: str
    target_type: str  # 'api', 'web', 'repository', 'service'
    base_url: Optional[str] = None
    workspace_path: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    status: str = "ACTIVE"


class VerificationRunModel(BaseModel):
    run_id: str
    target_id: str
    target_version: str
    profile: str
    idempotency_key: str
    started_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: Optional[str] = None
    status: str = "IN_PROGRESS"  # IN_PROGRESS, COMPLETED, FAILED
    decision: Optional[str] = None  # ALLOW, HOLD, BLOCK, ERROR
    exit_code: Optional[int] = None
    rationale: Optional[str] = None


class FindingModel(BaseModel):
    finding_id: str
    run_id: str
    asvs_id: str
    test_id: str
    capability: str
    applicability: str
    status: str
    severity: str
    confidence: str
    policy_mandatory: bool
    adapter_name: str
    adapter_version: str
    adapter_state: str
    reason: str
    expected_json: str
    observed_json: str
    evidence_id: Optional[str] = None
    duration_ms: float = 0.0
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class StoredEvidenceModel(BaseModel):
    evidence_id: str
    run_id: str
    sequence_number: int
    asvs_id: str
    content_hash: str
    previous_evidence_hash: str
    signature: str
    key_id: str
    record_json: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class UserAccountModel(BaseModel):
    user_id: str
    username: str
    password_hash: str
    salt: str
    role: str  # 'admin', 'auditor', 'developer'
    is_active: bool = True
    password_iterations: Optional[int] = None
    last_login_at: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class AuditEventModel(BaseModel):
    event_id: str
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    actor: str
    action: str
    details: str
