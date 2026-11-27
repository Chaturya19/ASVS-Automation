# CYBER-64: Security Verification Requirements Specification

**Standard:** OWASP ASVS (Application Security Verification Standard) v5.0.0 (Graded L1/L2/L3)  
**Dominant Specialization:** Software Modelling & DevOps  
**Version:** 1.0 (Frozen Baseline)  
**Last Frozen:** 2026-09-29T16:30:00Z  

---

## 1. Overview and Assessment Boundary
This document defines the formal, versioned, machine-readable security verification requirements for project `CYBER-64`. The requirements are mapped to ASVS assurance levels, verification methods (static, dynamic, hybrid, manual), expected test oracles, and target components.

In accordance with the **Authoritative Implementation Specification (Section 3 & Section 16)**:
* **The Five Controlled States:** Every requirement must resolve to `PASS`, `FAIL`, `UNVERIFIABLE`, `ERROR`, or `HOLD`.
* **The No-Default-Pass Rule:** Unchecked, timed-out, or missing requirements must **NEVER** silently default to `PASS`.

---

## 2. Requirement Registry Catalog

| Requirement ID | ASVS Level | Category | Verification Type | Automatable | Severity | Test ID | Oracle ID | Target Component |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **REQ-AUTH-001** | L1 | Authentication | Dynamic | `true` | Critical | `TEST-DYN-AUTH-001` | `ORACLE-AUTH-001` | `api_gateway` |
| **REQ-AUTH-002** | L2 | Authentication | Dynamic | `true` | Critical | `TEST-DYN-AUTH-002` | `ORACLE-AUTH-002` | `iam_service` |
| **REQ-AUTH-003** | L2 | Authentication | Dynamic | `true` | Critical | `TEST-DYN-AUTH-003` | `ORACLE-AUTH-003` | `iam_service` |
| **REQ-AC-001** | L1 | Access Control | Dynamic | `true` | High | `TEST-DYN-AC-001` | `ORACLE-AC-001` | `authorization_engine` |
| **REQ-AC-002** | L2 | Access Control | Dynamic | `true` | High | `TEST-DYN-AC-002` | `ORACLE-AC-002` | `storage_api` |
| **REQ-CONF-001** | L1 | Configuration | Hybrid | `true` | Medium | `TEST-HYB-CONF-001` | `ORACLE-CONF-001` | `service_config` |
| **REQ-CONF-002** | L1 | Configuration | Dynamic | `true` | Medium | `TEST-DYN-CONF-002` | `ORACLE-CONF-002` | `http_middleware` |
| **REQ-SEC-001** | L1 | Architecture & Secrets | Static | `true` | Critical | `TEST-STAT-SEC-001` | `ORACLE-SEC-001` | `source_code` |
| **REQ-DEP-001** | L1 | Dependencies | Static | `true` | High | `TEST-STAT-DEP-001` | `ORACLE-DEP-001` | `dependencies` |
| **REQ-INP-001** | L1 | Input Validation | Dynamic | `true` | High | `TEST-DYN-INP-001` | `ORACLE-INP-001` | `input_validator` |
| **REQ-UNVERIF-001** | L3 | Cryptography & HSM | Dynamic | `false` | Critical | `TEST-UNVERIF-HSM-001` | `ORACLE-UNVERIF-001` | `hardware_security` |
| **REQ-UNVERIF-002** | L3 | Architecture & Governance | Manual | `false` | Medium | `TEST-UNVERIF-MANUAL-002` | `ORACLE-UNVERIF-002` | `governance_audit` |

---

## 3. Requirement Details and Verification Criteria

### REQ-AUTH-001: API Authentication Enforcement
* **Standard Level:** ASVS L1
* **Description:** Verify that all protected application endpoints require a valid HTTP Authorization Bearer token.
* **Pass Criterion:** Unauthenticated requests receive HTTP 401 Unauthorized with standard error payload.
* **Fail Criterion:** Protected resource accessible without credentials (HTTP 200).

### REQ-AUTH-002: Cryptographic Token Signature Verification
* **Standard Level:** ASVS L2
* **Description:** Verify that authentication tokens are verified using asymmetric public keys, rejecting alg="none" or signature tampering.
* **Pass Criterion:** Tampered signatures return HTTP 401.
* **Fail Criterion:** Signature verification skipped or manipulated token accepted.

### REQ-AUTH-003: Token Expiry and Immediate Revocation
* **Standard Level:** ASVS L2
* **Description:** Verify that token revocation lists (or expiry timestamps) are checked immediately, preventing stale authorization cache use.
* **Pass Criterion:** Revoked tokens immediately yield HTTP 401/403.
* **Fail Criterion:** Revoked token accepted due to stale cache (reproduced in NT-5).

### REQ-AC-001: Role-Based Access Control (Least Privilege)
* **Standard Level:** ASVS L1
* **Description:** Verify that administrative and verification endpoints enforce explicit role permissions (`admin` vs `user`).
* **Pass Criterion:** Non-admin role receives HTTP 403 Forbidden.
* **Fail Criterion:** Non-admin user can invoke privileged endpoints.

### REQ-AC-002: Path Traversal Prevention
* **Standard Level:** ASVS L2
* **Description:** Verify that file retrieval endpoints reject directory traversal sequences (`../`, `%2e%2e%2f`).
* **Pass Criterion:** Traversal sequences return HTTP 400 or HTTP 403.
* **Fail Criterion:** Arbitrary file contents read or traversed.

### REQ-CONF-001: Production Debug Mode Disabled
* **Standard Level:** ASVS L1
* **Description:** Verify statically and dynamically that `debug=True` is disabled in production configurations and stack traces are suppressed.
* **Pass Criterion:** Config defines `DEBUG=False` and invalid routes do not leak tracebacks.
* **Fail Criterion:** Stack trace or verbose internal debug state exposed.

### REQ-CONF-002: Mandatory Security Headers
* **Standard Level:** ASVS L1
* **Description:** Verify that HTTP responses include standard defensive headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Strict-Transport-Security`, `X-Frame-Options: DENY`).
* **Pass Criterion:** All four headers present in HTTP responses.
* **Fail Criterion:** One or more defensive headers omitted.

### REQ-SEC-001: No Hard-Coded Credentials in Source
* **Standard Level:** ASVS L1
* **Description:** Verify that source code contains no API keys, private keys, or passwords.
* **Pass Criterion:** Regex and AST secret scanners find zero hard-coded credential entropy patterns.
* **Fail Criterion:** Secret pattern or raw credentials found in repository files.

### REQ-DEP-001: Known Vulnerable Dependency Scanning
* **Standard Level:** ASVS L1
* **Description:** Verify that dependencies do not contain known high/critical CVEs.
* **Pass Criterion:** Dependency audit returns zero high/critical CVE matches.
* **Fail Criterion:** Pinned dependency has unmitigated critical vulnerability.

### REQ-INP-001: Structured Input Validation
* **Standard Level:** ASVS L1
* **Description:** Verify that API inputs validate strictly against schema definitions and reject SQL injection probes.
* **Pass Criterion:** Malformed payloads rejected with HTTP 422 / 400.
* **Fail Criterion:** SQL injection or unvalidated payload triggers server error or raw SQL execution.

### REQ-UNVERIF-001: Hardware Security Module (HSM) Key Storage Validation
* **Standard Level:** ASVS L3
* **Description:** Requires physical attestation from an external hardware security module (FIPS 140-3 L3).
* **Automated Status:** `UNVERIFIABLE` in standard CI/CD environment without physical HSM interface.
* **Policy Decision:** **HOLD** (Never default to PASS).

### REQ-UNVERIF-002: Architectural Segregation and Formal Threat Review
* **Standard Level:** ASVS L3
* **Description:** Requires formal architectural dual-custody audit signed by accredited independent auditor.
* **Automated Status:** `UNVERIFIABLE` (Manual review).
* **Policy Decision:** **HOLD** (Never default to PASS).

---

## 4. Traceability Invariant
Per **Section 14 & NT-3**:
Any verification finding that cannot be mapped directly to a registered Requirement ID in this catalog is classified as an **untraceable finding**, immediately routed to `HOLD`, and strictly forbidden from becoming accepted `PASS` evidence.
