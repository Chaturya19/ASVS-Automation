"""INDEPENDENT EVIDENCE INTEGRITY VERIFICATION - runs out-of-band.

Verifies the evidence written by live demo runs without trusting the writing
process: the Ed25519 signing key is supplied from OUTSIDE the repository, so a
correct verification proves the on-disk signatures really derive from that key.

Checks per per-run hash chain (EVID-RUN-<token>-000N.json):
  1. Ed25519 signature of every record against the supplied key's public key.
  2. Content hash and hash-chain linkage (genesis -> ... -> latest).
  3. Strict sequence numbers (1, 2, 3, ...) - no gaps, no reordering.
  4. Match against the signed root anchor (REG-10 tamper / REG-11 truncation).
Plus a pure-stdlib SHA-256 recompute for the simple hash-stamped records
(EvidenceVault and SIEM export records), and a deliberate tamper probe on a
TEMPORARY copy to prove the verifier actually rejects modified records.

Usage:
  python verify_evidence_demo.py <evidence_dir> <signing_key_hex_file>
"""
import hashlib
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from verifier.evidence.vault import (
    CryptographicEvidenceVault, canonical_json_bytes,
)


def load_public_key(key_file: Path) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key_file.read_text().strip()))


def verify_hash_stamped(record_file: Path) -> tuple:
    data = json.loads(record_file.read_text(encoding="utf-8"))
    stored = data.pop("sha256_hash", None)
    if not stored:
        return False, "no sha256_hash field"
    recomputed = hashlib.sha256(json.dumps(data, sort_keys=True).encode("utf-8")).hexdigest()
    return stored == recomputed, "sha256 matches" if stored == recomputed else "hash mismatch"


def main(evidence_dir: Path, key_file: Path) -> int:
    private_key = load_public_key(key_file)
    pub = private_key.public_key()
    vault = CryptographicEvidenceVault(evidence_dir=evidence_dir, private_key=private_key)
    key_id = vault.key_id

    chains = {}
    hash_stamped = []
    for f in sorted(evidence_dir.glob("EVID-*.json")):
        data = json.loads(f.read_text(encoding="utf-8"))
        if "sequence_number" in data:
            token = re.sub(r"-\d{4}\.json$", "", f.name)
            chains.setdefault(token, []).append(f)
        else:
            hash_stamped.append(f)

    print(f"Evidence dir : {evidence_dir}")
    print(f"Signing key  : {key_file} (external to repository)")
    print(f"key_id       : {key_id}")
    print(f"Found        : {len(chains)} signed hash chains, {len(hash_stamped)} hash-stamped records\n")

    all_ok = True
    for token, files in sorted(chains.items()):
        records = [json.loads(f.read_text(encoding="utf-8")) for f in sorted(files)]
        anchor = next(
            (a for a in vault_anchor_iter(vault.anchor_file)
             if a.get("latest_evidence_hash") == records[-1].get("content_hash")),
            None,
        )
        if anchor is None:
            print(f"[FAIL] {token}: no matching root anchor")
            all_ok = False
            continue
        anchor_key_match = anchor.get("key_id") == key_id
        ok, reason = vault.verify_ledger_against_root_anchor(records, anchor, public_key=pub)
        sigs = sum(1 for r in records if r.get("signature"))
        print(f"[{'PASS' if ok and anchor_key_match else 'FAIL'}] {token}: "
              f"{len(records)} records, {sigs} Ed25519 signatures verified, "
              f"anchor key match={anchor_key_match} - {reason}")
        all_ok = all_ok and ok and anchor_key_match

    for f in hash_stamped:
        ok, reason = verify_hash_stamped(f)
        print(f"[{'PASS' if ok else 'FAIL'}] {f.name}: hash-stamped record - {reason}")
        all_ok = all_ok and ok

    print("\n--- tamper probe (temporary copy, vault untouched) ---")
    chain_files = sorted(chains.values())[0]
    last = json.loads(chain_files[-1].read_text(encoding="utf-8"))
    anchor = next(
        (a for a in vault_anchor_iter(vault.anchor_file)
         if a.get("latest_evidence_hash") == last.get("content_hash")),
        None,
    )
    with tempfile.TemporaryDirectory() as td:
        for f in chain_files:
            shutil.copy(f, Path(td) / f.name)
        victim = chain_files[1]
        data = json.loads(victim.read_text(encoding="utf-8"))
        for k in ("operation", "phase", "run_id", "evidence_id"):
            if isinstance(data.get(k), str):
                data[k] = data[k] + " TAMPERED"
                break
        (Path(td) / victim.name).write_text(json.dumps(data), encoding="utf-8")
        shutil.copy(vault.anchor_file, Path(td) / vault.anchor_file.name)
        probe_vault = CryptographicEvidenceVault(evidence_dir=td, private_key=private_key)
        tampered = [json.loads(f.read_text(encoding="utf-8")) for f in sorted(Path(td).glob("EVID-*.json"))]
        ok, reason = probe_vault.verify_ledger_against_root_anchor(tampered, anchor, public_key=pub)
        print(f"[{'PASS' if not ok else 'FAIL'}] tampered record rejected: {reason}")
        all_ok = all_ok and not ok

    print(f"\nOVERALL: {'ALL INTEGRITY CHECKS PASSED' if all_ok else 'INTEGRITY FAILURES DETECTED'}")
    return 0 if all_ok else 1


def vault_anchor_iter(anchor_file: Path):
    if not anchor_file.exists():
        return
    for line in anchor_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            yield json.loads(line)


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1]), Path(sys.argv[2])))
