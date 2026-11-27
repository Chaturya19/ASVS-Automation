"""
CYBER-64: Cryptographic Evidence Vault & Root Anchor Subsystem
Software Modelling & DevOps Specialization

Implements:
  1. RFC 8785 JSON Canonicalization Scheme (JCS) deterministic serialization.
  2. SHA-256 payload digest calculation.
  3. Continuous cryptographic hash-chaining (previous_evidence_hash).
  4. True asymmetric Ed25519 digital signatures (cryptography.hazmat.primitives.asymmetric.ed25519).
  5. Isolated Root Anchor Log to defeat ledger truncation and rollback attacks (REG-10, REG-11).
"""

import os
import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple, Union

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

from verifier.contracts import VerificationResult, VerificationStatus, EvidenceRecord


def canonical_json_bytes(obj: Any) -> bytes:
    """
    Serializes a Python object to canonical JSON (RFC 8785 subset).
    - UTF-8 encoded
    - Sorted keys recursively
    - Compact separators (',', ':') with zero extraneous whitespace
    """
    return json.dumps(
        obj,
        sort_keys=True,
        ensure_ascii=False,
        separators=(',', ':')
    ).encode('utf-8')


class CanonicalEvidenceRecord:
    """Helper representing a canonical evidence record before and after signing."""

    def __init__(
        self,
        evidence_id: str,
        run_id: str,
        sequence_number: int,
        target_id: str,
        target_version: str,
        asvs_id: str,
        verification_method: str,
        tool: str,
        tool_version: str,
        configuration_hash: str,
        expected: Dict[str, Any],
        observed: Dict[str, Any],
        status: VerificationStatus,
        timestamp: str,
        previous_evidence_hash: str,
        content_hash: Optional[str] = None,
        signature: Optional[str] = None,
        key_id: Optional[str] = None,
        signature_algorithm: str = "Ed25519"
    ):
        self.evidence_id = evidence_id
        self.run_id = run_id
        self.sequence_number = sequence_number
        self.target_id = target_id
        self.target_version = target_version
        self.asvs_id = asvs_id
        self.verification_method = verification_method
        self.tool = tool
        self.tool_version = tool_version
        self.configuration_hash = configuration_hash
        self.expected = expected
        self.observed = observed
        self.status = status
        self.timestamp = timestamp
        self.previous_evidence_hash = previous_evidence_hash
        self.content_hash = content_hash or ""
        self.signature = signature or ""
        self.key_id = key_id or ""
        self.signature_algorithm = signature_algorithm

    def get_canonical_payload(self) -> Dict[str, Any]:
        """Returns dictionary of all data fields that constitute the payload hash."""
        status_val = self.status.value if hasattr(self.status, "value") else str(self.status)
        return {
            "asvs_id": self.asvs_id,
            "configuration_hash": self.configuration_hash,
            "evidence_id": self.evidence_id,
            "expected": self.expected,
            "observed": self.observed,
            "previous_evidence_hash": self.previous_evidence_hash,
            "run_id": self.run_id,
            "sequence_number": self.sequence_number,
            "status": status_val,
            "target_id": self.target_id,
            "target_version": self.target_version,
            "timestamp": self.timestamp,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "verification_method": self.verification_method
        }

    def compute_content_hash(self) -> str:
        payload_bytes = canonical_json_bytes(self.get_canonical_payload())
        return hashlib.sha256(payload_bytes).hexdigest()

    def get_signing_bytes(self) -> bytes:
        """Constructs canonical binary payload for asymmetric signing."""
        h = self.content_hash or self.compute_content_hash()
        return f"{self.run_id}:{self.sequence_number}:{self.previous_evidence_hash}:{h}".encode("utf-8")

    def to_dict(self) -> Dict[str, Any]:
        status_val = self.status.value if hasattr(self.status, "value") else str(self.status)
        return {
            "evidence_id": self.evidence_id,
            "run_id": self.run_id,
            "sequence_number": self.sequence_number,
            "target_id": self.target_id,
            "target_version": self.target_version,
            "asvs_id": self.asvs_id,
            "verification_method": self.verification_method,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "configuration_hash": self.configuration_hash,
            "expected": self.expected,
            "observed": self.observed,
            "status": status_val,
            "timestamp": self.timestamp,
            "previous_evidence_hash": self.previous_evidence_hash,
            "content_hash": self.content_hash,
            "signature": self.signature,
            "key_id": self.key_id,
            "signature_algorithm": self.signature_algorithm
        }


class CryptographicEvidenceVault:
    """
    Production vault managing Ed25519 signing, hash-chaining,
    and external root anchor verification.
    """

    GENESIS_HASH = "0" * 64

    def __init__(
        self,
        evidence_dir: Optional[Union[str, Path]] = None,
        anchor_file: Optional[Union[str, Path]] = None,
        private_key: Optional[ed25519.Ed25519PrivateKey] = None
    ):
        base_dir = Path(__file__).resolve().parent.parent.parent
        self.evidence_dir = Path(evidence_dir) if evidence_dir else (base_dir / "evidence")
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        
        self.anchor_file = Path(anchor_file) if anchor_file else (self.evidence_dir / "root_anchors.jsonl")
        
        # Load or generate Ed25519 Keypair
        self.private_key = private_key or self._load_or_generate_key()
        self.public_key = self.private_key.public_key()
        self.key_id = hashlib.sha256(
            self.public_key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw
            )
        ).hexdigest()[:16]

    def _load_or_generate_key(self) -> ed25519.Ed25519PrivateKey:
        """Load a configured Ed25519 key; never silently replace a malformed key.

        Ephemeral keys remain available only when no key is configured, for local
        development and isolated tests. Deployments must inject a persistent key
        through CYBER64_SIGNING_KEY or provide a key through a KMS-backed adapter.
        Production refuses to start on an ephemeral key so that evidence signatures
        stay verifiable across restarts and every execution path (including direct
        pipeline/worker entry points that bypass Settings) enforces the same rule.
        """
        env_key_hex = os.environ.get("CYBER64_SIGNING_KEY")
        # Treat blank/whitespace-only values as "not configured" so container
        # orchestrators passing empty env vars (CYBER64_SIGNING_KEY=${VAR:-})
        # fall through to ephemeral key generation instead of raising.
        if env_key_hex is not None and env_key_hex.strip() != "":
            try:
                raw_bytes = bytes.fromhex(env_key_hex.strip())
                return ed25519.Ed25519PrivateKey.from_private_bytes(raw_bytes)
            except (ValueError, TypeError) as exc:
                raise ValueError(
                    "CYBER64_SIGNING_KEY is configured but invalid; expected a 32-byte "
                    "Ed25519 private key encoded as 64 hexadecimal characters."
                ) from exc
        env_name = (os.environ.get("CYBER64_ENV") or "development").strip().lower()
        if env_name == "production":
            raise RuntimeError(
                "CYBER64_SIGNING_KEY is required in production; refusing to sign evidence "
                "with an ephemeral key. Configure a persistent 32-byte Ed25519 private key "
                "(64 hexadecimal characters) or pass one via the private_key argument."
            )
        return ed25519.Ed25519PrivateKey.generate()

    def sign_record(
        self,
        record: CanonicalEvidenceRecord
    ) -> CanonicalEvidenceRecord:
        """Computes SHA-256 payload digest and signs record with Ed25519 private key."""
        record.content_hash = record.compute_content_hash()
        sign_bytes = record.get_signing_bytes()
        sig = self.private_key.sign(sign_bytes)
        record.signature = sig.hex()
        record.key_id = self.key_id
        return record

    def commit_verification_result(
        self,
        result: VerificationResult,
        sequence_number: int,
        previous_evidence_hash: str
    ) -> Tuple[CanonicalEvidenceRecord, Path]:
        """
        Transforms a VerificationResult into an immutable, signed EvidenceRecord on disk.
        """
        record = CanonicalEvidenceRecord(
            evidence_id=f"EVID-{result.run_id}-{sequence_number:04d}",
            run_id=result.run_id,
            sequence_number=sequence_number,
            target_id=result.target_id,
            target_version=result.target_version,
            asvs_id=result.asvs_id,
            verification_method=result.test_id,
            tool=result.adapter_name,
            tool_version=result.adapter_version,
            configuration_hash=hashlib.sha256(result.ruleset_version.encode()).hexdigest(),
            expected=result.expected_behavior,
            observed=result.observed_behavior,
            status=result.status,
            timestamp=result.timestamp,
            previous_evidence_hash=previous_evidence_hash
        )

        signed_record = self.sign_record(record)
        record_dict = signed_record.to_dict()

        target_file = self.evidence_dir / f"{signed_record.evidence_id}.json"
        target_file.write_text(json.dumps(record_dict, indent=2), encoding="utf-8")

        return signed_record, target_file

    def create_root_anchor(
        self,
        run_id: str,
        latest_record: CanonicalEvidenceRecord
    ) -> Dict[str, Any]:
        """
        Creates and signs an external trust anchor representing the end of an evidence run.
        Appends to anchor log to prevent rollback and truncation attacks.
        """
        timestamp = datetime.now(timezone.utc).isoformat()
        anchor_payload = {
            "run_id": run_id,
            "latest_sequence_number": latest_record.sequence_number,
            "latest_evidence_hash": latest_record.content_hash,
            "timestamp": timestamp,
            "key_id": self.key_id
        }

        canonical_bytes = canonical_json_bytes(anchor_payload)
        anchor_signature = self.private_key.sign(canonical_bytes).hex()

        anchor_record = {
            **anchor_payload,
            "anchor_signature": anchor_signature,
            "signature_algorithm": "Ed25519"
        }

        with open(self.anchor_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(anchor_record) + "\n")

        return anchor_record

    def get_latest_anchor(self, run_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves latest root anchor for a given run."""
        if not self.anchor_file.exists():
            return None
        latest = None
        for line in self.anchor_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                if rec.get("run_id") == run_id:
                    latest = rec
            except Exception:
                continue
        return latest

    def verify_record(
        self,
        record: Union[Dict[str, Any], CanonicalEvidenceRecord],
        public_key: Optional[ed25519.Ed25519PublicKey] = None
    ) -> Tuple[bool, str]:
        """
        Verifies individual record:
          1. Validates content_hash against canonical RFC 8785 serialization.
          2. Validates Ed25519 asymmetric signature.
        """
        pub_k = public_key or self.public_key

        if isinstance(record, dict):
            status_str = record.get("status", "")
            try:
                stat = VerificationStatus(status_str)
            except Exception:
                stat = VerificationStatus.ERROR

            rec = CanonicalEvidenceRecord(
                evidence_id=record.get("evidence_id", ""),
                run_id=record.get("run_id", ""),
                sequence_number=record.get("sequence_number", 0),
                target_id=record.get("target_id", ""),
                target_version=record.get("target_version", ""),
                asvs_id=record.get("asvs_id", ""),
                verification_method=record.get("verification_method", ""),
                tool=record.get("tool", ""),
                tool_version=record.get("tool_version", ""),
                configuration_hash=record.get("configuration_hash", ""),
                expected=record.get("expected", {}),
                observed=record.get("observed", {}),
                status=stat,
                timestamp=record.get("timestamp", ""),
                previous_evidence_hash=record.get("previous_evidence_hash", ""),
                content_hash=record.get("content_hash", ""),
                signature=record.get("signature", ""),
                key_id=record.get("key_id", "")
            )
        else:
            rec = record

        # 1. Content Hash Verification
        recomputed_hash = rec.compute_content_hash()
        if recomputed_hash != rec.content_hash:
            return False, f"Content hash mismatch for {rec.evidence_id}: stored {rec.content_hash} != recomputed {recomputed_hash}"

        # 2. Ed25519 Signature Verification
        if not rec.signature:
            return False, f"Missing Ed25519 digital signature on {rec.evidence_id}"

        try:
            sig_bytes = bytes.fromhex(rec.signature)
            sign_bytes = rec.get_signing_bytes()
            pub_k.verify(sig_bytes, sign_bytes)
        except InvalidSignature:
            return False, f"Cryptographic signature invalid on {rec.evidence_id}: Ed25519 signature verification failed."
        except Exception as exc:
            return False, f"Signature verification error on {rec.evidence_id}: {str(exc)}"

        return True, "Valid"

    def verify_chain(
        self,
        records: List[Union[Dict[str, Any], CanonicalEvidenceRecord]],
        public_key: Optional[ed25519.Ed25519PublicKey] = None
    ) -> Tuple[bool, str]:
        """
        Verifies complete evidence ledger:
          - Records ordered by strictly increasing sequence_number (1, 2, 3...)
          - Hash chaining: records[i].previous_evidence_hash == records[i-1].content_hash
          - Genesis hash on first record: '0' * 64
          - Individual content hash and Ed25519 signature validity
        """
        if not records:
            return False, "Evidence ledger is empty."

        pub_k = public_key or self.public_key
        expected_prev_hash = self.GENESIS_HASH

        for i, rec_raw in enumerate(records, start=1):
            valid, reason = self.verify_record(rec_raw, pub_k)
            if not valid:
                return False, f"Record verification failed at position {i}: {reason}"

            seq = rec_raw.get("sequence_number") if isinstance(rec_raw, dict) else rec_raw.sequence_number
            prev_hash = rec_raw.get("previous_evidence_hash") if isinstance(rec_raw, dict) else rec_raw.previous_evidence_hash
            content_hash = rec_raw.get("content_hash") if isinstance(rec_raw, dict) else rec_raw.content_hash

            if seq != i:
                return False, f"Sequence number out of order at position {i}: found {seq}, expected {i}"

            if prev_hash != expected_prev_hash:
                return False, (
                    f"Hash chain broken at position {i}: "
                    f"previous_evidence_hash '{prev_hash}' does not match expected '{expected_prev_hash}'"
                )

            expected_prev_hash = content_hash

        return True, "Evidence chain verified"

    def verify_ledger_against_root_anchor(
        self,
        records: List[Union[Dict[str, Any], CanonicalEvidenceRecord]],
        anchor: Dict[str, Any],
        public_key: Optional[ed25519.Ed25519PublicKey] = None
    ) -> Tuple[bool, str]:
        """
        Verifies evidence records against external root anchor.
        Enforces REG-10 (tampering) and REG-11 (truncation/rollback).
        """
        pub_k = public_key or self.public_key

        # 1. Verify anchor signature
        anchor_sig = anchor.get("anchor_signature")
        if not anchor_sig:
            return False, "Root anchor missing cryptographic signature."

        anchor_payload = {
            "run_id": anchor.get("run_id"),
            "latest_sequence_number": anchor.get("latest_sequence_number"),
            "latest_evidence_hash": anchor.get("latest_evidence_hash"),
            "timestamp": anchor.get("timestamp"),
            "key_id": anchor.get("key_id")
        }

        try:
            pub_k.verify(bytes.fromhex(anchor_sig), canonical_json_bytes(anchor_payload))
        except Exception:
            return False, "Root anchor signature is cryptographically invalid."

        # 2. Check Truncation (REG-11): record count must match anchor latest_sequence_number
        expected_seq = anchor.get("latest_sequence_number")
        if len(records) != expected_seq:
            return False, (
                f"Ledger Truncation / Rollback Detected: Root anchor commits to {expected_seq} records, "
                f"but ledger contains only {len(records)} records."
            )

        # 3. Check chain validity and latest hash
        chain_valid, chain_reason = self.verify_chain(records, pub_k)
        if not chain_valid:
            return False, f"Ledger chain validation failed: {chain_reason}"

        last_record = records[-1]
        last_hash = last_record.get("content_hash") if isinstance(last_record, dict) else last_record.content_hash
        expected_hash = anchor.get("latest_evidence_hash")

        if last_hash != expected_hash:
            return False, (
                f"Ledger Root Mismatch: Latest record hash '{last_hash}' does not match "
                f"trusted root anchor '{expected_hash}'."
            )

        return True, "Ledger matches root anchor perfectly"
