"""
CYBER-64: Evidence Store & Cryptographic Hash Vault
Software Modelling & DevOps Specialization
Produces machine-readable, tamper-evident JSON evidence records with SHA-256 integrity signatures.
Fulfills Section 18 of the specification.
"""

import json
import hashlib
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone



class EvidenceVault:
    """
    Manages immutable verification evidence files.
    Every evidence record contains complete provenance, timestamps, configurations,
    and cryptographic SHA-256 hashes.
    """

    def __init__(self, evidence_dir: Optional[str] = None):
        self.evidence_dir = Path(evidence_dir) if evidence_dir else (
            Path(__file__).resolve().parent.parent.parent / "evidence"
        )
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.index_file = self.evidence_dir / "evidence_index.json"
        self._ensure_index()

    def _ensure_index(self) -> None:
        if not self.index_file.exists():
            with open(self.index_file, "w", encoding="utf-8") as f:
                json.dump({"created_at": datetime.now(timezone.utc).isoformat(), "records": []}, f, indent=2)

    def record_evidence(
        self,
        evidence_id: str,
        operation: str,
        phase: str,
        metadata: Dict[str, Any],
        findings: Optional[List[Dict[str, Any]]] = None,
        kpi_metrics: Optional[Dict[str, Any]] = None,
    ) -> Path:
        """
        Creates and writes a permanent evidence file with SHA-256 signature.
        """
        timestamp = datetime.now(timezone.utc).isoformat()
        record_content = {
            "evidence_id": evidence_id,
            "operation": operation,
            "phase": phase,
            "timestamp": timestamp,
            "metadata": metadata,
            "findings": findings or [],
            "kpi_metrics": kpi_metrics or {},
        }

        # Calculate payload hash excluding self-referential hash
        serialized = json.dumps(record_content, sort_keys=True)
        sha256_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        record_content["sha256_hash"] = sha256_hash

        file_path = self.evidence_dir / f"{evidence_id}.json"
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(record_content, f, indent=2)

        # Update index
        self._update_index(evidence_id, file_path.name, sha256_hash, operation, timestamp)
        return file_path

    def _update_index(self, evidence_id: str, filename: str, sha256_hash: str, operation: str, timestamp: str) -> None:
        with open(self.index_file, "r", encoding="utf-8") as f:
            index = json.load(f)

        # Remove existing if overwriting
        index["records"] = [r for r in index["records"] if r["evidence_id"] != evidence_id]
        index["records"].append({
            "evidence_id": evidence_id,
            "filename": filename,
            "sha256_hash": sha256_hash,
            "operation": operation,
            "timestamp": timestamp,
        })

        with open(self.index_file, "w", encoding="utf-8") as f:
            json.dump(index, f, indent=2)

    def verify_integrity(self, evidence_id: str) -> bool:
        """Verifies that the file on disk matches its recorded SHA-256 hash."""
        file_path = self.evidence_dir / f"{evidence_id}.json"
        if not file_path.exists():
            return False

        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        stored_hash = data.pop("sha256_hash", None)
        if not stored_hash:
            return False

        recomputed = hashlib.sha256(json.dumps(data, sort_keys=True).encode("utf-8")).hexdigest()
        return stored_hash == recomputed
