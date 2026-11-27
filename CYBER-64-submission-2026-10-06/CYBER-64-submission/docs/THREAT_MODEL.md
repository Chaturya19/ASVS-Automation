# CYBER-64: Comprehensive Threat Model & Security Architecture

**Product:** Automating Application Security Verification Against a Graded Standard  
**Specialization:** Software Modelling & DevOps (OWASP ASVS v5.0.0)  
**Standard:** OWASP ASVS v5.0.0 Graded System  
**Threat Modeling Methodology:** STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)  

---

## 1. Overview & Trust Boundaries

The CYBER-64 platform automatically executes dynamic and static application security verification against target workloads, arbitrates findings using an independent ground-truth oracle, anchors tamper-evident cryptographic evidence, and enforces fail-closed release gates in continuous delivery pipelines.

Because the verification platform itself executes network probes, parses untrusted source code, and makes authoritative deployment gate decisions, it must withstand adversarial conditions across its internal and external boundaries.

### Trust Boundary Architecture

```
[ External Untrusted Network / Internet ]
                   │
                   ▼ (SSRF Boundary: DNS Pre-flight, IP Blacklist, Socket Peer Check)
[ Target Under Test / Customer Workload ]
                   │
                   ▼ (Scanner Sandboxing: AST parsing, Path traversal defense)
[ CYBER-64 Security Adapters & Engine ]
                   │
                   ├──────────────────────────────────────┐
                   ▼                                      ▼
[ Independent Verification Oracle ]        [ RBAC & Session Auth ]
                   │                                      │
                   ▼                                      ▼
[ Fail-Closed Policy Release Gate ]        [ SQLite / PostgreSQL ACID DB ]
                   │
                   ▼ (RFC 8785 Canonical JSON + Ed25519 Signature + Parent Chaining)
[ Cryptographic Evidence Vault ]
                   │
                   ▼ (External Trust Boundary Anchor Log)
[ Separate Root Anchor Storage ]
```

---

## 2. STRIDE Threat Analysis & Defensive Mitigations

| Threat ID | STRIDE Category | Threat Description | Attack Vector / Scenario | Implemented Mitigation & Verification |
| :--- | :--- | :--- | :--- | :--- |
| **THREAT-01** | **Tampering / SSRF** | Probe redirects or connects to Cloud Metadata Service | An attacker provides `http://169.254.169.254/latest/meta-data/` as target URL or configures a 302 redirect from an external server to cloud metadata to exfiltrate IAM role credentials. | **`verifier.security.ssrf.SSRFProtector`**: Multi-hop validation before every request. Pre-flight DNS resolution validates IP against blacklist (`169.254.169.254`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`). Redirects re-validate destination IP before following. Socket peer IP verified. Enforced by `test_reg16_cloud_metadata_rejected`, `test_reg17_redirect_to_private_ip_blocked`. |
| **THREAT-02** | **Tampering** | Evidence Ledger Modification | An insider or attacker with filesystem access alters finding records in `evidence/*.json` to turn `FAIL` into `PASS`. | **Cryptographic Evidence Vault**: Each record is encoded into RFC 8785 canonical JSON, digested via SHA-256, cryptographically chained to `previous_evidence_hash`, and signed with an Ed25519 private key. Tampering with any byte invalidates signature and content hash. Enforced by `test_reg10_modified_evidence_fails_verification`. |
| **THREAT-03** | **Tampering / Repudiation** | Evidence Ledger Truncation / Rollback | An attacker removes the last $N$ findings from the ledger to conceal recent vulnerability discoveries without modifying the remaining records. | **External Root Anchor Trust Boundary**: Every verification run publishes a signed root anchor containing `root_hash`, `record_count`, and `run_id` to an append-only anchor log (`evidence/root_anchors.jsonl`). Any truncation causes a count and hash mismatch against the trusted anchor. Enforced by `test_reg11_truncation_breaks_root_anchor`. |
| **THREAT-04** | **Elevation of Privilege** | Release Gate Bypass via Default PASS | An adapter times out, encounters a 404, or crashes, and the system assumes the requirement passed due to absence of reported vulnerabilities. | **O4 Invariant: $P(\text{unverifiable} \to \text{PASS}) = 0$**: Release gate evaluation enforces fail-closed logic. Missing evidence, scanner errors, or unmapped routes strictly emit `UNVERIFIABLE` or `ERROR`, halting release with `HOLD` (exit 2) or `BLOCK` (exit 1). Enforced by `test_reg06_404_never_pass`, `test_reg07_unmapped_route_unverifiable`, `test_nt1_unchecked_requirements_never_pass`. |
| **THREAT-05** | **Tampering / Spoofing** | Flawed or Compromised Scanner Adapter | A static or dynamic scanner adapter has a logic bug, false negative, or compromised dependency that claims a requirement passed when the code is vulnerable. | **Independent Verification Oracle**: A separate, non-overlapping ground-truth oracle inspects runtime artifacts and baseline contracts independently. If adapter says `PASS` but oracle detects vulnerability, an `ORACLE_MISMATCH` is raised, forcing pipeline decision to `HOLD` (exit 2). Enforced by `test_reg04_oracle_executes_in_pipeline`, `test_reg05_oracle_mismatch_blocks`. |
| **THREAT-06** | **Information Disclosure** | Hardcoded Credentials & Secret Leakage | Application source code, configuration files, or test suites contain live API keys, tokens, or default passwords. | **AC-W & REG-23**: Zero hardcoded credentials in committed Python code. High-entropy Shannon entropy scanner ($H \ge 4.5$) with automated pattern masking (`AKIA***`). Enforced by `test_reg23_zero_hardcoded_credentials`. |
| **THREAT-07** | **Elevation of Privilege** | Session Token Replay / Stale Revocation | An attacker attempts to reuse an expired or revoked session token to access privileged verification endpoints. | **Opaque 256-bit Tokens with Instant Invalidation**: Tokens are generated via `secrets.token_urlsafe(32)`, tracked in `user_accounts` and active session cache with 8-hour TTL. Revocation deletes the session immediately with zero propagation delay. Enforced by `test_nt5_revoked_token_propagation`. |
| **THREAT-08** | **Denial of Service** | Mid-Verification Crash / Process Termination | A system crash, SIGSEGV, or power failure during verification corrupts the run state and leaves inconsistent data. | **Durable Checkpointing & WAL Event Journal**: Monotonic write-ahead journaling with `os.fsync()` after every event. Crash recovery reconciler detects incomplete runs, recovers verified checkpoints, and replays state deterministically without data loss. Enforced by `test_recovery_from_simulated_crash`. |
| **THREAT-09** | **Tampering** | ASVS Catalog Poisoning | An adversary modifies requirement texts or lowers requirement severity levels in catalog JSON files. | **Pinned Published Checksum Validation**: On startup, `ASVSRegistry` computes SHA-256 of `requirements.json` and asserts exact match with pinned `checksum.txt`. Any mismatch fails closed immediately via `CatalogIntegrityError`. Enforced by `test_reg20_catalog_checksum_validation`. |
| **THREAT-10** | **Elevation of Privilege** | Immature Scanner Promotion | A development or experimental scanner adapter is used to generate release-gate `PASS` evidence before achieving qualification thresholds. | **Qualification Thresholds (REG-24)**: Release gate checks `adapter_state == PRODUCTION_VALIDATED`. Adapters in `PLANNED` or `IMPLEMENTED` state claiming `PASS` result in immediate gate `BLOCK` (exit code 1). Enforced by `test_reg24_immature_adapter_pass_blocked`. |

---

## 3. Defense-in-Depth Implementation Matrix

```mermaid
graph TD
    subgraph NetworkLayer["1. Network Layer (Kubernetes & Host)"]
        K8sNetPol["Kubernetes NetworkPolicy<br/>(Block 169.254.169.254 & RFC1918)"]
        DockerUser["Non-Root Container User<br/>(UID 10001: appuser)"]
    end

    subgraph ApplicationLayer["2. Application Layer (FastAPI & Adapters)"]
        SSRF["SSRF Protector (Pre-flight DNS + Peer check)"]
        Sandbox["Workspace Path SandboxManager"]
        RBAC["PBKDF2 Auth & Granular RBAC (Admin/Dev/Auditor)"]
    end

    subgraph DecisionLayer["3. Verification & Gating Layer"]
        Adapters["5 Production-Qualified Adapters"]
        Oracle["Independent Ground-Truth Oracle"]
        Gate["Fail-Closed Release Policy Gate"]
    end

    subgraph CryptographicLayer["4. Cryptographic Storage Layer"]
        Canonical["RFC 8785 Canonical JSON"]
        Ed25519["Ed25519 Digital Signatures"]
        Chaining["Parent Hash Chaining (SHA-256)"]
        RootAnchors["External Root Anchor Trust Boundary"]
    end

    NetworkLayer --> ApplicationLayer
    ApplicationLayer --> DecisionLayer
    DecisionLayer --> CryptographicLayer
```

---

## 4. Operational Security & Key Management

1. **Ed25519 Key Generation**: Generated via standard OS CSPRNG (`secrets.token_bytes` and `cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.generate()`).
2. **Key Storage**: Private key stored in restricted file (`evidence/.vault_key.pem`) with 0600 permissions, or injected via `VAULT_PRIVATE_KEY_PEM` environment variable in production Kubernetes environments.
3. **Public Key Distribution**: Public key distributed in `evidence/vault_public.pem` and embedded in exported evidence records (`key_id`).
4. **Anchor Rotation**: External root anchors stored in append-only JSONL log with monotonic sequence numbers, ensuring that historical evidence cannot be rewritten without detection.
