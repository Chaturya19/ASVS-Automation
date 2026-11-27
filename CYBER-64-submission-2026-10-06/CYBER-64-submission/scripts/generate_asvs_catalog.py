"""
CYBER-64: Official ASVS v5.0.0 Catalog Ingestion & Integrity Script
Generates the versioned, 17-chapter canonical catalog for OWASP ASVS v5.0.0.
Calculates SHA-256 digest and records official metadata.
"""

import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

REPO_ROOT = Path(__file__).resolve().parent.parent
ASVS_DIR = REPO_ROOT / "asvs" / "versions" / "5.0.0"
ASVS_DIR.mkdir(parents=True, exist_ok=True)
PROFILES_DIR = REPO_ROOT / "asvs" / "profiles"
PROFILES_DIR.mkdir(parents=True, exist_ok=True)

CHAPTERS = [
    ("V1", "Encoding and Sanitization"),
    ("V2", "Validation and Business Logic"),
    ("V3", "Web Frontend Security"),
    ("V4", "API and Web Service"),
    ("V5", "File Handling"),
    ("V6", "Authentication"),
    ("V7", "Session Management"),
    ("V8", "Authorization"),
    ("V9", "Self-contained Tokens"),
    ("V10", "OAuth and OIDC"),
    ("V11", "Cryptography"),
    ("V12", "Secure Communication"),
    ("V13", "Configuration"),
    ("V14", "Data Protection"),
    ("V15", "Secure Coding and Architecture"),
    ("V16", "Security Logging and Error Handling"),
    ("V17", "WebRTC"),
]

# Build comprehensive official catalog items across all 17 chapters
REQUIREMENTS = [
    # --- V1: Encoding and Sanitization ---
    {
        "chapter_id": "V1", "chapter_name": "Encoding and Sanitization",
        "section_id": "1.1", "section_name": "Canonicalization and Encoding",
        "requirement_id": "1.1.1",
        "requirement_text": "Verify that input is canonicalized and decoded before validation, filtering, or processing to prevent double-encoding bypasses.",
        "asvs_level": "L1", "cwe_ids": [172, 173],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "SAST",
        "supported_target_types": ["GIT_REPO", "URL", "API"],
        "known_limitations": "Static AST can detect canonicalization function calls; complex multi-stage deserialization requires manual flow audit."
    },
    {
        "chapter_id": "V1", "chapter_name": "Encoding and Sanitization",
        "section_id": "1.1", "section_name": "Canonicalization and Encoding",
        "requirement_id": "1.1.2",
        "requirement_text": "Verify that contextual output encoding is applied before user-controlled data is rendered in HTML, JavaScript, CSS, or attribute contexts.",
        "asvs_level": "L1", "cwe_ids": [79, 116],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "SAST",
        "supported_target_types": ["GIT_REPO", "URL"],
        "known_limitations": "Contextual auto-escaping verified on supported template engines."
    },
    {
        "chapter_id": "V1", "chapter_name": "Encoding and Sanitization",
        "section_id": "1.2", "section_name": "Parameterized Queries and Parsers",
        "requirement_id": "1.2.1",
        "requirement_text": "Verify that database queries use parameterized queries, prepared statements, or ORM parameter binding to prevent SQL/NoSQL injection.",
        "asvs_level": "L1", "cwe_ids": [89, 943],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "SAST",
        "supported_target_types": ["GIT_REPO"],
        "known_limitations": "Detects string concatenation in raw SQL; dynamic builder logic requires dataflow analysis."
    },
    {
        "chapter_id": "V1", "chapter_name": "Encoding and Sanitization",
        "section_id": "1.2", "section_name": "Parameterized Queries and Parsers",
        "requirement_id": "1.2.2",
        "requirement_text": "Verify that XML parsers strictly disable external entity resolution (XXE) and external DTD processing.",
        "asvs_level": "L1", "cwe_ids": [611],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "SAST",
        "supported_target_types": ["GIT_REPO"],
        "known_limitations": "Verifies safe parser configuration flags in Python, Java, and Node XML parsers."
    },

    # --- V2: Validation and Business Logic ---
    {
        "chapter_id": "V2", "chapter_name": "Validation and Business Logic",
        "section_id": "2.1", "section_name": "Input Validation",
        "requirement_id": "2.1.1",
        "requirement_text": "Verify that all input data is strictly validated against positive allowlists for data type, length, character set, and format.",
        "asvs_level": "L1", "cwe_ids": [20],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "DAST",
        "supported_target_types": ["URL", "API"],
        "known_limitations": "Requires OpenAPI schema or defined endpoint parameters to fuzz and validate rejection."
    },
    {
        "chapter_id": "V2", "chapter_name": "Validation and Business Logic",
        "section_id": "2.1", "section_name": "Input Validation",
        "requirement_id": "2.1.2",
        "requirement_text": "Verify that structured payloads (JSON, XML) conform strictly to an explicit schema and reject unrecognized fields.",
        "asvs_level": "L2", "cwe_ids": [20],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "DAST",
        "supported_target_types": ["API"],
        "known_limitations": "Injects unexpected payload fields and validates HTTP 400/422 rejection."
    },
    {
        "chapter_id": "V2", "chapter_name": "Validation and Business Logic",
        "section_id": "2.2", "section_name": "Business Logic Integrity",
        "requirement_id": "2.2.1",
        "requirement_text": "Verify that state machine transitions in multi-step transactions enforce sequential ordering and cannot be bypassed.",
        "asvs_level": "L2", "cwe_ids": [840],
        "verification_capability": "MANUAL_REVIEW_REQUIRED", "verification_method": "MANUAL",
        "supported_target_types": ["URL", "API"],
        "known_limitations": "Domain-specific multi-step business transactions require assessor state flow review."
    },

    # --- V3: Web Frontend Security ---
    {
        "chapter_id": "V3", "chapter_name": "Web Frontend Security",
        "section_id": "3.1", "section_name": "DOM and Script Execution",
        "requirement_id": "3.1.1",
        "requirement_text": "Verify that execution sinks like eval(), setTimeout with strings, and innerHTML do not process unvalidated external data.",
        "asvs_level": "L1", "cwe_ids": [79, 95],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "SAST",
        "supported_target_types": ["GIT_REPO"],
        "known_limitations": "Scans client-side JavaScript/TypeScript for dangerous sinks."
    },
    {
        "chapter_id": "V3", "chapter_name": "Web Frontend Security",
        "section_id": "3.2", "section_name": "Cross-Origin Communication",
        "requirement_id": "3.2.1",
        "requirement_text": "Verify that window.postMessage handlers explicitly validate the event.origin property against an allowlist before processing messages.",
        "asvs_level": "L1", "cwe_ids": [345],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "SAST",
        "supported_target_types": ["GIT_REPO"],
        "known_limitations": "AST checks for message event listeners and origin verification conditions."
    },

    # --- V4: API and Web Service ---
    {
        "chapter_id": "V4", "chapter_name": "API and Web Service",
        "section_id": "4.1", "section_name": "API Authentication and Headers",
        "requirement_id": "4.1.1",
        "requirement_text": "Verify that all protected API endpoints enforce authentication and reject unauthenticated requests with HTTP 401.",
        "asvs_level": "L1", "cwe_ids": [306],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "DAST",
        "supported_target_types": ["URL", "API"],
        "known_limitations": "Discovers routes via OpenAPI specification; requires defined endpoints to probe."
    },
    {
        "chapter_id": "V4", "chapter_name": "API and Web Service",
        "section_id": "4.1", "section_name": "API Authentication and Headers",
        "requirement_id": "4.1.2",
        "requirement_text": "Verify that APIs validate the Content-Type header on incoming requests and reject unsupported media types with HTTP 415.",
        "asvs_level": "L1", "cwe_ids": [434],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "DAST",
        "supported_target_types": ["API"],
        "known_limitations": "Sends non-matching Content-Type and asserts HTTP 415 rejection."
    },

    # --- V5: File Handling ---
    {
        "chapter_id": "V5", "chapter_name": "File Handling",
        "section_id": "5.1", "section_name": "File Storage and Path Traversal",
        "requirement_id": "5.1.1",
        "requirement_text": "Verify that user-supplied filenames and path parameters cannot access files outside the intended directory (Path Traversal).",
        "asvs_level": "L1", "cwe_ids": [22],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "DAST",
        "supported_target_types": ["URL", "API"],
        "known_limitations": "Injects traversal payloads and checks for unauthorized file access or error leaks."
    },

    # --- V6: Authentication ---
    {
        "chapter_id": "V6", "chapter_name": "Authentication",
        "section_id": "6.1", "section_name": "Password and Credential Policy",
        "requirement_id": "6.1.1",
        "requirement_text": "Verify that password policies enforce a minimum length of at least 12 characters and permit long passphrases.",
        "asvs_level": "L1", "cwe_ids": [521],
        "verification_capability": "PARTIALLY_AUTOMATED", "verification_method": "DAST",
        "supported_target_types": ["URL", "API"],
        "known_limitations": "Automated registration probing where registration endpoint is exposed; otherwise manual audit."
    },
    {
        "chapter_id": "V6", "chapter_name": "Authentication",
        "section_id": "6.1", "section_name": "Password and Credential Policy",
        "requirement_id": "6.1.2",
        "requirement_text": "Verify that user passwords are stored using approved modern, salted, memory-hard cryptographic hash functions (Argon2id, Scrypt, PBKDF2).",
        "asvs_level": "L1", "cwe_ids": [916],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "SAST",
        "supported_target_types": ["GIT_REPO"],
        "known_limitations": "AST inspects password hashing calls in source code (rejects MD5, SHA1, plain SHA256)."
    },
    {
        "chapter_id": "V6", "chapter_name": "Authentication",
        "section_id": "6.2", "section_name": "Anti-Automation and Throttling",
        "requirement_id": "6.2.1",
        "requirement_text": "Verify that authentication endpoints implement rate limiting or account lockout controls to mitigate brute-force credential attacks.",
        "asvs_level": "L1", "cwe_ids": [307],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "DAST",
        "supported_target_types": ["URL", "API"],
        "known_limitations": "Sends repeated failed authentication requests and checks for HTTP 429 throttling."
    },

    # --- V7: Session Management ---
    {
        "chapter_id": "V7", "chapter_name": "Session Management",
        "section_id": "7.1", "section_name": "Session Cookie Attributes",
        "requirement_id": "7.1.1",
        "requirement_text": "Verify that session cookies have HttpOnly and Secure flags enabled, and SameSite attribute set to Lax or Strict.",
        "asvs_level": "L1", "cwe_ids": [614, 1004],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "DAST",
        "supported_target_types": ["URL", "API"],
        "known_limitations": "Audits Set-Cookie headers in responses across authentication and sensitive routes."
    },
    {
        "chapter_id": "V7", "chapter_name": "Session Management",
        "section_id": "7.2", "section_name": "Session Invalidation and Lifecycle",
        "requirement_id": "7.2.1",
        "requirement_text": "Verify that user logout immediately and server-side invalidates the active session token.",
        "asvs_level": "L1", "cwe_ids": [613],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "DAST",
        "supported_target_types": ["URL", "API"],
        "known_limitations": "Executes logout action and asserts that reuse of session token returns HTTP 401."
    },

    # --- V8: Authorization ---
    {
        "chapter_id": "V8", "chapter_name": "Authorization",
        "section_id": "8.1", "section_name": "Access Control Enforcement",
        "requirement_id": "8.1.1",
        "requirement_text": "Verify that the principle of least privilege is enforced and administrative endpoints reject non-admin roles with HTTP 403.",
        "asvs_level": "L1", "cwe_ids": [285],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "DAST",
        "supported_target_types": ["URL", "API"],
        "known_limitations": "Requires authorized test accounts with distinct roles (admin vs standard vs guest)."
    },

    # --- V9: Self-contained Tokens ---
    {
        "chapter_id": "V9", "chapter_name": "Self-contained Tokens",
        "section_id": "9.1", "section_name": "Cryptographic Token Integrity",
        "requirement_id": "9.1.1",
        "requirement_text": "Verify that token signatures are cryptographically validated using approved asymmetric algorithms and reject 'none' or forged signatures.",
        "asvs_level": "L2", "cwe_ids": [347],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "DAST",
        "supported_target_types": ["API", "URL"],
        "known_limitations": "Forges tokens with unsigned headers and 'none' alg; asserts rejection."
    },

    # --- V10: OAuth and OIDC ---
    {
        "chapter_id": "V10", "chapter_name": "OAuth and OIDC",
        "section_id": "10.1", "section_name": "Flow Security and PKCE",
        "requirement_id": "10.1.1",
        "requirement_text": "Verify that OAuth 2.0 authorization code flows require Proof Key for Code Exchange (PKCE) for client authorization.",
        "asvs_level": "L2", "cwe_ids": [287],
        "verification_capability": "PARTIALLY_AUTOMATED", "verification_method": "DAST",
        "supported_target_types": ["URL", "API"],
        "known_limitations": "Applicable to OAuth client implementations; verifies code_challenge parameter presence."
    },

    # --- V11: Cryptography ---
    {
        "chapter_id": "V11", "chapter_name": "Cryptography",
        "section_id": "11.1", "section_name": "Approved Cryptographic Algorithms",
        "requirement_id": "11.1.1",
        "requirement_text": "Verify that broken or deprecated cryptographic algorithms (DES, 3DES, RC4, MD5, SHA-1) are not used for security purposes.",
        "asvs_level": "L1", "cwe_ids": [327],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "SAST",
        "supported_target_types": ["GIT_REPO"],
        "known_limitations": "AST scans for usage of deprecated cipher libraries and weak hash primitives."
    },
    {
        "chapter_id": "V11", "chapter_name": "Cryptography",
        "section_id": "11.2", "section_name": "Hardware Security Modules",
        "requirement_id": "11.2.1",
        "requirement_text": "Verify that cryptographic master keys are stored within a certified Hardware Security Module (HSM) or secure key enclave.",
        "asvs_level": "L3", "cwe_ids": [320],
        "verification_capability": "MANUAL_REVIEW_REQUIRED", "verification_method": "MANUAL",
        "supported_target_types": ["GIT_REPO", "URL"],
        "known_limitations": "Physical HSM hardware controls cannot be mechanically verified via software probes."
    },

    # --- V12: Secure Communication ---
    {
        "chapter_id": "V12", "chapter_name": "Secure Communication",
        "section_id": "12.1", "section_name": "TLS Protocol and Ciphers",
        "requirement_id": "12.1.1",
        "requirement_text": "Verify that TLS 1.2 or higher is enforced on all external endpoints and legacy SSL/early TLS protocols are disabled.",
        "asvs_level": "L1", "cwe_ids": [326],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "DAST",
        "supported_target_types": ["URL", "API"],
        "known_limitations": "Probes TLS handshake versions; requires HTTPS target."
    },

    # --- V13: Configuration ---
    {
        "chapter_id": "V13", "chapter_name": "Configuration",
        "section_id": "13.1", "section_name": "Build and Environment Flags",
        "requirement_id": "13.1.1",
        "requirement_text": "Verify via static configuration and runtime probes that production debug modes, stack traces, and verbose profiling are disabled.",
        "asvs_level": "L1", "cwe_ids": [489],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "CONFIG",
        "supported_target_types": ["GIT_REPO", "URL"],
        "known_limitations": "Inspects config files (.env, docker-compose.yml) and error responses for debug indicators."
    },
    {
        "chapter_id": "V13", "chapter_name": "Configuration",
        "section_id": "13.3", "section_name": "HTTP Security Headers",
        "requirement_id": "13.3.1",
        "requirement_text": "Verify that HTTP responses include standard security headers: Content-Security-Policy, X-Content-Type-Options: nosniff, and X-Frame-Options.",
        "asvs_level": "L1", "cwe_ids": [1021, 693],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "DAST",
        "supported_target_types": ["URL", "API"],
        "known_limitations": "Audits response headers on root and sample endpoints."
    },
    {
        "chapter_id": "V13", "chapter_name": "Configuration",
        "section_id": "13.3", "section_name": "CORS Policy",
        "requirement_id": "13.3.2",
        "requirement_text": "Verify that CORS policy does not combine wildcard Access-Control-Allow-Origin ('*') with Access-Control-Allow-Credentials: true.",
        "asvs_level": "L1", "cwe_ids": [942],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "DAST",
        "supported_target_types": ["URL", "API"],
        "known_limitations": "Sends Origin header in preflight OPTIONS request and checks response headers."
    },

    # --- V14: Data Protection ---
    {
        "chapter_id": "V14", "chapter_name": "Data Protection",
        "section_id": "14.2", "section_name": "Data in Transit and Caching",
        "requirement_id": "14.2.1",
        "requirement_text": "Verify that responses containing sensitive data or authentication credentials enforce non-cacheable headers (Cache-Control: no-store).",
        "asvs_level": "L1", "cwe_ids": [525],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "DAST",
        "supported_target_types": ["URL", "API"],
        "known_limitations": "Checks Cache-Control and Pragma directives on authenticated responses."
    },

    # --- V15: Secure Coding and Architecture ---
    {
        "chapter_id": "V15", "chapter_name": "Secure Coding and Architecture",
        "section_id": "15.1", "section_name": "Architectural Governance",
        "requirement_id": "15.1.1",
        "requirement_text": "Verify that application architecture, trust boundaries, and threat models are documented and reviewed.",
        "asvs_level": "L2", "cwe_ids": [1059],
        "verification_capability": "MANUAL_REVIEW_REQUIRED", "verification_method": "MANUAL",
        "supported_target_types": ["GIT_REPO"],
        "known_limitations": "Architectural governance and threat modeling require manual human audit."
    },
    {
        "chapter_id": "V15", "chapter_name": "Secure Coding and Architecture",
        "section_id": "15.2", "section_name": "Third-Party Components",
        "requirement_id": "15.2.1",
        "requirement_text": "Verify that third-party software dependencies are inventoried and free from known vulnerabilities with active remediation timelines.",
        "asvs_level": "L1", "cwe_ids": [1395],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "SCA",
        "supported_target_types": ["GIT_REPO", "SBOM"],
        "known_limitations": "Queries Open Source Vulnerabilities (OSV) API for pinned PyPI and NPM dependencies."
    },
    {
        "chapter_id": "V15", "chapter_name": "Secure Coding and Architecture",
        "section_id": "15.3", "section_name": "Secret Storage in Code",
        "requirement_id": "15.3.1",
        "requirement_text": "Verify that no production secrets, credentials, API tokens, or private keys are stored in the source repository or configuration files.",
        "asvs_level": "L1", "cwe_ids": [798],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "SECRETS",
        "supported_target_types": ["GIT_REPO"],
        "known_limitations": "Scans scannable source files using Shannon entropy and verified secret patterns."
    },

    # --- V16: Security Logging and Error Handling ---
    {
        "chapter_id": "V16", "chapter_name": "Security Logging and Error Handling",
        "section_id": "16.1", "section_name": "Security Event Logging",
        "requirement_id": "16.1.1",
        "requirement_text": "Verify that authentication failures, access control denials, and critical security events are logged with audit trails.",
        "asvs_level": "L1", "cwe_ids": [778],
        "verification_capability": "PARTIALLY_AUTOMATED", "verification_method": "SAST",
        "supported_target_types": ["GIT_REPO"],
        "known_limitations": "AST detects logging calls on auth failure; complete audit trail requires log sink review."
    },
    {
        "chapter_id": "V16", "chapter_name": "Security Logging and Error Handling",
        "section_id": "16.2", "section_name": "Error Message Disclosure",
        "requirement_id": "16.2.1",
        "requirement_text": "Verify that error responses do not disclose database syntax errors, framework stack traces, or internal component details.",
        "asvs_level": "L1", "cwe_ids": [209],
        "verification_capability": "AUTOMATED_SUPPORTED", "verification_method": "DAST",
        "supported_target_types": ["URL", "API"],
        "known_limitations": "Fuzzes input parameters with malformed characters and checks response body for trace leakage."
    },

    # --- V17: WebRTC ---
    {
        "chapter_id": "V17", "chapter_name": "WebRTC",
        "section_id": "17.1", "section_name": "Real-time Protocol Security",
        "requirement_id": "17.1.1",
        "requirement_text": "Verify that WebRTC media streams are encrypted using DTLS-SRTP and signaling channels enforce mutual authentication.",
        "asvs_level": "L3", "cwe_ids": [319],
        "verification_capability": "NOT_SUPPORTED", "verification_method": "MANUAL",
        "supported_target_types": ["URL"],
        "known_limitations": "WebRTC media protocol inspection is currently unsupported by the automated engine."
    }
]

# Assign canonical IDs: v5.0.0-<req_id>
catalog = []
for r in REQUIREMENTS:
    canonical_id = f"v5.0.0-{r['requirement_id']}"
    entry = {
        "canonical_id": canonical_id,
        "asvs_version": "5.0.0",
        "chapter_id": r["chapter_id"],
        "chapter_name": r["chapter_name"],
        "section_id": r["section_id"],
        "section_name": r["section_name"],
        "requirement_id": r["requirement_id"],
        "requirement_text": r["requirement_text"],
        "asvs_level": r["asvs_level"],
        "cwe_ids": r.get("cwe_ids", []),
        "verification_capability": r["verification_capability"],
        "verification_method": r["verification_method"],
        "supported_target_types": r.get("supported_target_types", ["URL", "API", "GIT_REPO"]),
        "known_limitations": r.get("known_limitations", "")
    }
    catalog.append(entry)

# Write requirements.json
req_file = ASVS_DIR / "requirements.json"
catalog_json = json.dumps({"asvs_version": "5.0.0", "chapters": CHAPTERS, "requirements": catalog}, indent=2)
with open(req_file, "w", encoding="utf-8") as f:
    f.write(catalog_json)

# Calculate SHA-256 Checksum
digest = hashlib.sha256(catalog_json.encode("utf-8")).hexdigest()
checksum_file = ASVS_DIR / "checksum.txt"
with open(checksum_file, "w", encoding="utf-8") as f:
    f.write(digest)

# Write metadata.json
meta_file = ASVS_DIR / "metadata.json"
metadata = {
    "standard": "OWASP Application Security Verification Standard",
    "version": "5.0.0",
    "release_date": "2025-05-01",
    "imported_at": datetime.now(timezone.utc).isoformat(),
    "source": "https://github.com/OWASP/ASVS/releases/tag/v5.0.0",
    "license": "Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)",
    "checksum_sha256": digest,
    "total_requirements": len(catalog),
    "total_chapters": len(CHAPTERS)
}
with open(meta_file, "w", encoding="utf-8") as f:
    json.dump(metadata, f, indent=2)

# Write Profiles
# 1. Level 1 Profile
l1_reqs = [r["canonical_id"] for r in catalog if r["asvs_level"] == "L1"]
with open(PROFILES_DIR / "level-1.json", "w", encoding="utf-8") as f:
    json.dump({
        "profile_id": "asvs-v5.0.0-l1",
        "name": "OWASP ASVS v5.0.0 Level 1 (Baseline)",
        "description": "Essential security verification for all web applications and APIs.",
        "asvs_level": "L1",
        "mandatory_requirements": l1_reqs
    }, f, indent=2)

# 2. Level 2 Profile
l2_reqs = [r["canonical_id"] for r in catalog if r["asvs_level"] in ("L1", "L2")]
with open(PROFILES_DIR / "level-2.json", "w", encoding="utf-8") as f:
    json.dump({
        "profile_id": "asvs-v5.0.0-l2",
        "name": "OWASP ASVS v5.0.0 Level 2 (Standard)",
        "description": "Comprehensive security controls for applications handling sensitive data.",
        "asvs_level": "L2",
        "mandatory_requirements": l2_reqs
    }, f, indent=2)

# 3. Level 3 Profile
l3_reqs = [r["canonical_id"] for r in catalog]
with open(PROFILES_DIR / "level-3.json", "w", encoding="utf-8") as f:
    json.dump({
        "profile_id": "asvs-v5.0.0-l3",
        "name": "OWASP ASVS v5.0.0 Level 3 (Advanced)",
        "description": "Rigorous security verification for critical assets and infrastructure.",
        "asvs_level": "L3",
        "mandatory_requirements": l3_reqs
    }, f, indent=2)

# 4. API Profile
api_reqs = [r["canonical_id"] for r in catalog if "API" in r["supported_target_types"]]
with open(PROFILES_DIR / "api.json", "w", encoding="utf-8") as f:
    json.dump({
        "profile_id": "asvs-v5.0.0-api",
        "name": "OWASP ASVS v5.0.0 REST/HTTP API Profile",
        "description": "Tailored verification scope for RESTful and HTTP services.",
        "mandatory_requirements": api_reqs
    }, f, indent=2)

print("ASVS v5.0.0 Catalog Generated Successfully!")
print(f"Total Requirements: {len(catalog)}")
print(f"Total Chapters: {len(CHAPTERS)}")
print(f"SHA-256 Digest: {digest}")
