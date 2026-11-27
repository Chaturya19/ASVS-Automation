# CYBER-64: Automating Application Security Verification Against a Graded Standard

[![Specialization](https://img.shields.io/badge/Specialization-Software%20Modelling%20%26%20DevOps-blue.svg)](docs/ARCHITECTURE.md)
[![Security Standard](https://img.shields.io/badge/Standard-ASVS%20v5.0.0%20subset-yellow.svg)](asvs/versions/5.0.0/requirements.json)
[![Tests](https://img.shields.io/badge/Tests-160%20Passed-brightgreen.svg)](tests/)
[![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.14-blue.svg)](requirements.txt)
[![Docker](https://img.shields.io/badge/Docker-Non--Root%20Hardened-2496ED.svg)](Dockerfile)
[![Evidence Vault](https://img.shields.io/badge/Evidence-Ed25519%20Prototype-yellow.svg)](evidence/)

> **Dominant Assessed Specialization:** Software Modelling & DevOps  
> **Supporting Specialization:** Cyber Security & Digital Trust  
> **Standard:** OWASP Application Security Verification Standard (ASVS) v5.0.0-oriented project catalog subset (33 local entries; not the complete official catalog)  
> **Core Engineering Contribution:** A prototype application-security verification platform exploring status separation, release gating, evidence integrity, and auditable reporting. Production suitability and ASVS coverage require further validation.

---

## 1. Executive Summary & Architecture Invariants

CYBER-64 is a prototype for automating selected application-security checks and connecting their results to a CI/CD-style release gate. It does not replace a complete ASVS assessment or manual review:

1. **Strict Four-Tier Status Separation:**
   * **Verification Capability:** `AUTOMATED_SUPPORTED`, `PARTIALLY_AUTOMATED`, `MANUAL_REVIEW_REQUIRED`, `NOT_SUPPORTED`
   * **Applicability:** `APPLICABLE`, `NOT_APPLICABLE`, `PENDING_DETERMINATION`
   * **Verification Result:** `PASS`, `FAIL`, `UNVERIFIABLE`, `ERROR`
   * **Pipeline Decision:** `ALLOW` (Exit Code 0), `HOLD` (Exit Code 2), `BLOCK` (Exit Code 1), `ERROR` (Exit Code 3)
2. **Fail-closed policy intent:** the release policy distinguishes `UNVERIFIABLE` from `PASS` and is designed to hold incomplete mandatory verification. Each adapter path still requires regression tests to establish that it never emits an unjustified `PASS`.
3. **ASVS v5.0.0-oriented catalog subset:** the repository currently contains 33 local catalog entries across 17 chapter labels. This is not the complete official catalog, and the local checksum only detects changes relative to the checked-in checksum file; it does not authenticate provenance.
4. **Five Adapter Implementations (qualification requires separate validation):**
   * Live OSV Dependency Software Composition Analysis (SCA)
   * Python AST Dangerous Sink Traverser (SAST)
   * High-Entropy Shannon Secret Scanner ($H \ge 4.5$)
   * OpenAPI Specification REST Protocol Prober (DAST)
   * Dynamic Defensive Security Headers Auditor
5. **Oracle evaluation:** oracle verdicts are represented and integrated into the release gate, but independence and coverage must be demonstrated per adapter/requirement before describing a verdict as independent ground truth.
6. **Cryptographic evidence prototype:** SHA-256 payload digests, hash chaining, Ed25519 signatures, and a local root-anchor log are implemented. A local anchor log is not an external trust boundary and does not alone prevent rollback if an attacker can replace the ledger and anchor together.
7. **Persistence implementation:** database models and SQLite-backed run/finding persistence are included. Production database configuration, migrations, credential management, and deployment security require environment-specific validation.

---

## 2. ASVS catalog and mapping scope

The checked-in file `asvs/versions/5.0.0/requirements.json` currently contains **33 local entries** and 17 chapter labels. It is a project catalog subset, not the complete official OWASP ASVS v5.0.0 release asset. Its checked-in checksum verifies local file consistency only; it does not establish that the content is authentic or complete.

Adapter mappings are maintained in `verifier/adapters/registry.py`. Treat these as project mappings requiring review against the official, pinned OWASP release before reporting compliance or ASVS coverage. Internal controls such as `REQ-AUTH-001` are not canonical ASVS IDs and must remain separate from the official requirement ID field.

ASVS is a verification standard, not a certification issued by this tool. Automated checks cover only the behaviors actually tested; requirements needing manual review must remain explicitly unverifiable until reviewed.

---

## 3. Quickstart & Execution Guide

### Option A: Launch Interactive Web Mission Control Dashboard (Recommended)
```powershell
# Starts live workload (port 8001), runs database migrations, and launches Mission Control (port 8000)
python run.py --dashboard --port 8000
```
Open **`http://localhost:8000`** in your browser.
* If no user accounts are registered yet, the setup banner will automatically invite you to create the initial Administrator account.
* Use the sidebar to navigate across all 6 core pillars:
  * 🔍 **Security Verification (O4 Engine)**: Run live testing against local or customer workloads.
  * 🚀 **CI/CD Continuous Delivery**: Trigger the 3-stage automated drift lifecycle demo.
  * ⚡ **Chaos & Checkpoint Recovery**: Simulate mid-flight crashes and trigger recovery.
  * 📐 **Software Modelling & UML**: Inspect system architecture, sequence flows, and deployment topology.
  * 📜 **Cryptographic Evidence**: Audit Ed25519 signatures, content hashes, and download signed records.
  * 📊 **Quantitative KPIs**: Run high-resolution 30-trial monotonic clock performance benchmarks.

### Option B: Execute Regression Test Suite (160 tests)
```powershell
python -m pytest -v

# Static analysis (ruff ships with the dev requirements)
python -m ruff check .
```

> The full suite completes in roughly 20–35 seconds on a typical laptop. A single
> drift-lifecycle integration test (`test_drift_lifecycle_demo_endpoint`) accounts for
> ~21 seconds of that — a monitoring harness with a shorter timeout can mistake this
> for a hang. Verified result (2026-10-05): **160 passed, 0 failed, 0 skipped**.

### Option C: Run Full Gated CI/CD Pipeline via CLI
```powershell
python ci/pipeline.py
# Strictly emits exit code: 0=ALLOW, 1=BLOCK, 2=HOLD, 3=ERROR
# HOLD (2) is the expected verdict for the default self-scan while the two
# independent rubric score sheets remain outstanding — it is fail-closed, not a failure.
```

### Option D: Run with Docker Compose (production profile)
```bash
docker compose up --build --wait
```
The compose stack runs the mission-control backend with `CYBER64_ENV=production`
(CSRF enforced, login throttling active, API docs disabled) behind local HTTP,
plus the target microservice workload with health-gated startup. On first launch
create the bootstrap administrator through the UI, or follow
[docs/PRODUCTION_READINESS.md](docs/PRODUCTION_READINESS.md) for the full runbook.

---

## 4. CI/CD Gate Exit Code Invariants

The continuous delivery release gate strictly enforces:

```
                  [ Adapter Verification Execution ]
                                  │
                  [ Independent Oracle Arbitration ]
                                  │
         ┌────────────────────────┼────────────────────────┐
         ▼                        ▼                        ▼
[ Critical Vulnerability ]  [ Missing Evidence ]     [ All Requirements ]
[   or Policy Mismatch   ]  [ or Immature Tool ]     [ Conforming + Proven]
         │                        │                        │
         ▼                        ▼                        ▼
     GATE: BLOCK              GATE: HOLD               GATE: ALLOW
   (Exit Code: 1)           (Exit Code: 2)           (Exit Code: 0)
```

| Exit Code | Gate Decision | Condition |
| :--- | :--- | :--- |
| **`0`** | **`ALLOW`** | 100% of mandatory requirements passed with verified cryptographic evidence, mature adapters, and valid oracle alignment. |
| **`1`** | **`BLOCK`** | One or more requirements failed (vulnerability detected), or unhandled security violation intercepted. |
| **`2`** | **`HOLD`** | Requirements are `UNVERIFIABLE`, adapter is immature (`PLANNED`/`IMPLEMENTED`), or independent oracle reports `ORACLE_MISMATCH`. Deployment held for manual review. |
| **`3`** | **`ERROR`** | Infrastructure failure, scanner exception, unreadable file, or catalog checksum mismatch. Fails closed. |

---

## 5. Production Hardening Profile (v1.1.0)

The v1.1.0 hardening pass makes the platform deployable as a production-grade
service. Highlights:

* **Central configuration:** every tunable is an environment variable read
  through `core/config.py`; the production profile fails closed (CSRF on,
  secure cookies, docs disabled, self-registration disabled, throttling on).
  See `.env.example` for the full reference.
* **Authentication & sessions:** PBKDF2-HMAC-SHA256 at 600,000 iterations with
  per-record iteration agility; opaque session tokens stored SHA-256-hashed in
  SQLite (WAL) so sessions survive restarts; double-submit CSRF tokens bound to
  each session; login throttling with lockout; audit events for registration,
  login success/failure, and session lifecycle.
* **Privilege-escalation guards:** the first registered account bootstraps as
  ADMIN; additional ADMIN accounts require an authenticated admin actor; the
  frontend defaults new registrations to non-privileged roles.
* **HTTP middleware:** request correlation IDs, structured access logs,
  Prometheus metrics, fail-closed JSON error handling (no stack traces to
  clients), CSRF enforcement, and defensive headers (CSP, X-Frame-Options,
  HSTS over TLS).
* **Observability:** `/health` (liveness), `/ready` (DB + evidence-store
  readiness), `/metrics` (Prometheus text format) on both the mission-control
  backend and the target workload; JSON logs in production.
* **Deployment artifacts:** hardened multi-stage `Dockerfile` (non-root
  UID/GID 10001), production-parity `docker-compose.yml` with healthchecks,
  Kubernetes manifests with probes, securityContext, and NetworkPolicy, and a
  CI workflow that gates on ruff, the full test suite, coverage, and the
  release-gate pipeline.

Operational procedures (first-run bootstrap, key management, backups,
monitoring, incident response) are documented in
[docs/PRODUCTION_READINESS.md](docs/PRODUCTION_READINESS.md).

---

## 6. Security Architecture & Threat Model

For the full STRIDE threat analysis, trust boundaries, and mitigations against SSRF, evidence tampering, truncation attacks, and key compromise, refer to [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

---

## 7. Acceptance Contract: Six KPIs, Campaign, and SIEM Retention

The platform implements the capstone acceptance contract as executable machinery,
not prose:

* **Frozen O2 baseline + KPI contract engine** — `baselines/o2_reference.json`
  (immutable between campaigns, SHA-256 fingerprinted) and `verifier/kpi_contract.py`.
  Every KPI resolves to a five-state verdict (PASS / FAIL / UNVERIFIABLE / ERROR / HOLD)
  with condition-wise trials, 95% t-based CIs where sampling applies, and the
  no-default-pass rule enforced. KPI-1 is human-scored via the versioned rubric
  and is never fabricated by the machine.
* **Seeded-violation fixtures** — `fixtures/seeded_violations.json`
  (`SEEDED-VIOLATIONS-v1.0.0`) with an independent trigger-replay oracle: no engine
  verdict is trusted as its own ground truth (KPI-2 / KPI-3).
* **Declared-load harness** — `baselines/load_profile.json` + `verifier/benchmark.py`
  (KPI-5 error rate, KPI-6 p95 latency, functional-quality probe).
* **Acceptance campaign (AC-1..4)** — one command runs all workload modes, the
  fault suite F1–F5, the load profile, and produces the evidence package:

  ```powershell
  ./.venv/Scripts/python.exe scripts/run_acceptance_campaign.py
  ```

  Artifacts land in `acceptance/<campaign_id>/` (manifest, evidence package, traces)
  with a `latest.json` pointer. The campaign also exposes
  `GET /api/acceptance/latest` and `GET /api/kpis/contract` on the running platform.
* **SIEM retention** — `POST /api/siem/export` packages alerts (verification
  FAIL/ERROR/HOLD findings + authentication failures), traces (recovery journal +
  campaign traces), audit events, and response evidence (vault integrity summary)
  into a hash-sealed export retained under `siem/exports/` and registered in the
  evidence vault. `GET /api/audit/events` and `GET /api/audit/export` (JSONL/CSV)
  provide filtered audit access.
* **K8s validation** — `scripts/validate_k8s.py` verifies the `k8s/` manifests
  cluster-independently (probes, resources, hardening, PVC wiring, NetworkPolicy
  SSRF egress guard, kustomize build): 12/12 checks.

**Grader-facing documents:** [docs/FINAL_REPORT.md](docs/FINAL_REPORT.md) (academic
report), [docs/MEASUREMENT_METHODOLOGY.md](docs/MEASUREMENT_METHODOLOGY.md),
[docs/RUBRIC.md](docs/RUBRIC.md) (KPI-1 rater workflow),
[docs/DEMO.md](docs/DEMO.md) + [docs/demo/DEMO_TRANSCRIPT.md](docs/demo/DEMO_TRANSCRIPT.md)
(live walkthrough + captured outputs), [docs/VIVA_PREP.md](docs/VIVA_PREP.md)
(presentation prep), [LIMITATIONS.md](LIMITATIONS.md) (claims boundary), and the
generated [docs/EVIDENCE_INDEX.md](docs/EVIDENCE_INDEX.md)
(`scripts/generate_evidence_index.py`).

## Reporting exports

Generate an auditable JSON and standalone HTML report from an existing run/evidence JSON:

```bash
python -m reporting.generate_report path/to/run-or-evidence.json --out-dir reports
```

The report flags non-canonical ASVS IDs, missing evidence, and PASS findings where expected and observed values differ. Review those flags before using the output for release decisions. A report SHA-256 digest is not a digital signature and does not provide an external trust anchor.

**Catalog scope note:** the checked-in `asvs/versions/5.0.0/requirements.json` currently contains 33 entries, not the complete official ASVS v5.0.0 requirement set. Do not describe current metrics as full ASVS coverage. CYBER-64 is a verification aid, not an OWASP certification.

## Submission packages

Two archives, built from this repository:

| Archive | Builder | Contents |
| :--- | :--- | :--- |
| **Clean release** (`CYBER-64-platform-<date>-clean.zip`) | `scripts/build_release_archive.py` | Source tree only — code, tests, docs, fixtures, baselines, rubric, deployment config. No runtime state. |
| **Final submission** (`CYBER-64-submission-<date>.zip`) | `scripts/build_submission_package.py` | Source tree **plus** reproducible evidence: acceptance campaigns, evidence-vault records with public root anchors, SIEM exports, live-demo logs and transcripts; generates `MANIFEST.txt` (per-file SHA-256) and `DEPENDENCIES_AND_LICENSES.md` inside the archive. |

Both builders fail the build if any database, cache, private-key-like file, or
nested archive would ship; the Ed25519 signing key is supplied at runtime via
`CYBER64_SIGNING_KEY` and is never stored in the repository. Read
[LIMITATIONS.md](LIMITATIONS.md) before relying on any claim in the packages.
