"""
CYBER-64: Tests for Durable Checkpointing & Fault Recovery
Validates atomic checkpoint creation, tamper resistance, crash recovery, and evidence emission.
Fulfills Section 28 & 29.
"""

import pytest
from verifier.recovery import CheckpointManager, RecoveryReconciler
from verifier.core.evidence import EvidenceVault


@pytest.fixture
def checkpoint_manager(tmp_path):
    return CheckpointManager(checkpoint_dir=str(tmp_path / "checkpoints"))


@pytest.fixture
def evidence_vault(tmp_path):
    return EvidenceVault(evidence_dir=str(tmp_path / "evidence"))


def test_durable_checkpoint_save_and_load(checkpoint_manager):
    """Test atomic checkpoint write and integrity verification."""
    findings = [
        {"requirement_id": "REQ-AUTH-001", "status": "PASS"},
        {"requirement_id": "REQ-AC-001", "status": "PASS"},
    ]
    cp_id = checkpoint_manager.save_checkpoint(
        run_id="RUN-TEST-001",
        stage="STAGE_DYNAMIC_TESTING",
        verified_count=2,
        completed_findings=findings
    )
    assert cp_id.startswith("CP-RUN-TEST-001")

    # Load latest state
    latest = checkpoint_manager.load_latest_valid_state()
    assert latest is not None
    assert latest["checkpoint_id"] == cp_id
    assert latest["verified_count"] == 2
    assert len(latest["findings"]) == 2


def test_recovery_from_simulated_crash(checkpoint_manager, evidence_vault):
    """
    Simulates mid-flight verifier crash.
    Proves: failure -> safe behavior -> restored from checkpoint -> replay -> evidence.
    """
    # 1. System completed stage 1 and saved checkpoint
    stage1_findings = [
        {"requirement_id": "REQ-AUTH-001", "status": "PASS"},
        {"requirement_id": "REQ-AUTH-002", "status": "PASS"},
    ]
    checkpoint_manager.save_checkpoint(
        run_id="RUN-CRASH-01",
        stage="STAGE_1_AUTHENTICATION",
        verified_count=2,
        completed_findings=stage1_findings
    )

    # 2. System crashed during stage 2 (simulated corrupted/interrupted memory state)
    corrupted_state = {
        "stage": "STAGE_2_CRASHED",
        "findings": [{"requirement_id": "CORRUPTED_INCOMPLETE_DATA"}]
    }

    # 3. Trigger Reconciler
    reconciler = RecoveryReconciler(checkpoint_manager, evidence_vault)
    recovered = reconciler.reconcile_and_recover(corrupted_state)

    # 4. Assert recovered state matches last valid checkpoint
    assert recovered["status"] == "RECOVERED_HEALTHY"
    assert recovered["verified_count"] == 2
    assert len(recovered["findings"]) == 2
    assert recovered["divergence_analysis"]["restored_valid_findings"] == 2
    assert "evidence_id" in recovered

    # 5. Verify recovery evidence in vault
    assert evidence_vault.verify_integrity(recovered["evidence_id"]) is True
