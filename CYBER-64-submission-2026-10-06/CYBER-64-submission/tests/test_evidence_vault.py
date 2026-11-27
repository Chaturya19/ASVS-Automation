"""
CYBER-64: Cryptographic Evidence Vault Regression Tests
Software Modelling & DevOps Specialization

Tests:
  - REG-10: Byte-level tampering breaks cryptographic verification
  - REG-11: Ledger truncation breaks external root anchor validation
"""

import pytest
import copy
from verifier.evidence.vault import CryptographicEvidenceVault
from verifier.contracts import VerificationResult, VerificationStatus, AdapterState


@pytest.fixture
def vault(tmp_path):
    evid_dir = tmp_path / "evidence"
    anc_file = tmp_path / "anchors.jsonl"
    return CryptographicEvidenceVault(evidence_dir=evid_dir, anchor_file=anc_file)


def test_reg10_modified_evidence_fails_verification(vault):
    """REG-10: Modified evidence records must fail cryptographic signature verification."""
    res = VerificationResult(
        verification_id="v1", run_id="r1", target_id="TARGET-01", target_version="1.0.0",
        asvs_id="v5.0.0-15.2.1", test_id="t1", status=VerificationStatus.PASS,
        adapter_name="sca", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
        reason="Clean scan"
    )

    rec, _ = vault.commit_verification_result(res, 1, vault.GENESIS_HASH)

    # 1. Verify unmodified record passes
    is_valid, reason = vault.verify_record(rec)
    assert is_valid is True

    # 2. Tamper with observed behavior
    tampered_rec = copy.deepcopy(rec)
    tampered_rec.observed["tampered_key"] = "malicious_modification"

    is_valid_tampered, reason_tampered = vault.verify_record(tampered_rec)
    assert is_valid_tampered is False
    assert "mismatch" in reason_tampered or "signature" in reason_tampered


def test_reg11_truncation_breaks_root_anchor(vault):
    """REG-11: Truncation or rollback of the evidence chain breaks external root anchor verification."""
    res1 = VerificationResult(
        verification_id="v1", run_id="r1", target_id="TARGET-01", target_version="1.0.0",
        asvs_id="v5.0.0-15.2.1", test_id="t1", status=VerificationStatus.PASS,
        adapter_name="sca", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
        reason="Clean"
    )
    rec1, _ = vault.commit_verification_result(res1, 1, vault.GENESIS_HASH)

    res2 = VerificationResult(
        verification_id="v2", run_id="r1", target_id="TARGET-01", target_version="1.0.0",
        asvs_id="v5.0.0-2.1.1", test_id="t2", status=VerificationStatus.FAIL,
        adapter_name="sast", adapter_version="1.0", adapter_state=AdapterState.PRODUCTION_VALIDATED,
        reason="Violation"
    )
    rec2, _ = vault.commit_verification_result(res2, 2, rec1.content_hash)

    # Sign root anchor for both records
    anchor = vault.create_root_anchor("r1", rec2)

    # Both records match anchor
    ok_full, _ = vault.verify_ledger_against_root_anchor([rec1, rec2], anchor)
    assert ok_full is True

    # Adversary attempts to drop rec2 (truncation attack)
    ok_truncated, reason_trunc = vault.verify_ledger_against_root_anchor([rec1], anchor)
    assert ok_truncated is False
    assert "Truncation" in reason_trunc


def test_invalid_configured_signing_key_fails_closed(tmp_path, monkeypatch):
    """A malformed configured signing key must not silently rotate to an ephemeral key."""
    monkeypatch.setenv("CYBER64_SIGNING_KEY", "not-a-valid-ed25519-key")
    with pytest.raises(ValueError, match="CYBER64_SIGNING_KEY is configured but invalid"):
        CryptographicEvidenceVault(
            evidence_dir=tmp_path / "evidence-invalid-key",
            anchor_file=tmp_path / "anchors-invalid-key.jsonl",
        )


def test_production_refuses_ephemeral_signing_key(tmp_path, monkeypatch):
    """Direct vault construction under production must fail closed without a key.

    Covers pipeline/worker entry points that build the vault without going through
    Settings, so the production guard cannot be bypassed by skipping config load.
    """
    monkeypatch.setenv("CYBER64_ENV", "production")
    monkeypatch.delenv("CYBER64_SIGNING_KEY", raising=False)
    with pytest.raises(RuntimeError, match="CYBER64_SIGNING_KEY is required in production"):
        CryptographicEvidenceVault(
            evidence_dir=tmp_path / "evidence-prod-nokey",
            anchor_file=tmp_path / "anchors-prod-nokey.jsonl",
        )


def test_production_accepts_persistent_signing_key(tmp_path, monkeypatch):
    """A valid persistent key lets the production vault initialize and sign."""
    monkeypatch.setenv("CYBER64_ENV", "production")
    monkeypatch.setenv("CYBER64_SIGNING_KEY", "ab" * 32)
    vault = CryptographicEvidenceVault(
        evidence_dir=tmp_path / "evidence-prod-key",
        anchor_file=tmp_path / "anchors-prod-key.jsonl",
    )
    assert vault.private_key is not None
