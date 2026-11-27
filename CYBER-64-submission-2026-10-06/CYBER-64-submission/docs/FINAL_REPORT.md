# Final Report — CYBER-64

**Project:** Automating Application Security Verification Against a Graded Standard
**Specialization:** Software Modelling & DevOps — OWASP ASVS v5.0.0
**Report date:** 2026-10-05
**Companion documents:** [EVIDENCE_INDEX.md](EVIDENCE_INDEX.md) · [MEASUREMENT_METHODOLOGY.md](MEASUREMENT_METHODOLOGY.md) · [RUBRIC.md](RUBRIC.md) · [ARCHITECTURE.md](ARCHITECTURE.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md) · [DEMO.md](DEMO.md) · [demo/DEMO_TRANSCRIPT.md](demo/DEMO_TRANSCRIPT.md)

> **Honesty statement.** Every number in this report comes from a machine-produced
> artifact in this repository (`acceptance/`, `evidence/`, `docs/demo/`, test runs).
> KPI-1 is **UNVERIFIABLE** because two independent human raters have not yet scored
> the rubric; the platform never fabricates a score, and neither does this report.
> Where a demonstration is constructed at the policy layer rather than a live scan
> (the ALLOW gate verdict), it is labeled as such.

---

## Abstract

Application security standards such as the OWASP Application Security Verification
Standard (ASVS) grade software against hundreds of requirements, but verification
outcomes in practice default untestable requirements to "pass", produce evidence that
cannot withstand scrutiny, and are executed once at release time rather than
continuously. This project designs and implements CYBER-64, a working verification
platform that binds a bounded 12-control OWASP ASVS v5.0.0 subset to a five-state
decision contract (PASS / FAIL / UNVERIFIABLE / ERROR / HOLD) in which no verdict is
ever granted by default. The platform ingests seeded-violation and external workloads,
runs static, dynamic and hybrid checks through adapters with independent oracles,
integrates the gate into continuous delivery so configuration drift is intercepted
before release, and emits tamper-evident evidence: a SHA-256 hash-chained ledger with
Ed25519-signed root anchors. Under a frozen O2 baseline and identical resource
envelope, the latest acceptance campaign (`ACC-20261005-044103-de777c`) measures
7/7 oracle-confirmed seeded-violation detections (KPI-2), zero false passes (KPI-3),
5/5 fault-injection recoveries (KPI-4), 0/30 errors and p95 latency 13.285 ms at
declared load (KPI-5, KPI-6) — all PASS — while KPI-1 remains UNVERIFIABLE pending
two independent rater sheets, by design. A 160-test regression suite passes with
zero failures. The system is fail-closed: unreachable targets synthesize ERROR
findings, and tampered evidence is rejected by out-of-band verification.

**Keywords:** application security verification; OWASP ASVS; DevSecOps; CI/CD release
gate; no-default-pass; tamper-evident evidence; Ed25519; fault injection; quantitative
KPIs; evidence integrity.

---

## 1. Introduction and problem statement

### 1.1 Context

Graded security standards (ASVS, and the vulnerability classes popularized by the
OWASP Top 10) define what "secure enough" means for an application. Industry
guidance — e.g., the NIST Secure Software Development Framework — asks teams to
verify requirements and to *prove* that verification happened. In practice, three
gaps recur:

1. **Default-to-pass.** Checklist-style verification marks anything the tool could
   not check as satisfied. A requirement that needs a human, an HSM, or a site visit
   silently counts toward compliance.
2. **Untrustworthy evidence.** Compliance reports are generated post hoc, are
   mutable, and are not bound cryptographically to the runs that produced them.
3. **Point-in-time verification.** Security checks run once at release; configuration
   drift afterwards is invisible until an incident.

### 1.2 Problem statement

Given a graded application-security standard (a bounded subset of OWASP ASVS
v5.0.0), design, implement, and quantitatively evaluate a platform that:
(P1) mechanically verifies the requirements that admit automation, (P2) reports the
remainder explicitly as unverifiable and *holds* the release rather than passing it,
(P3) intercepts drift continuously inside the delivery pipeline, (P4) emits a
complete, integrity-verifiable evidence package for a grader, and (P5) demonstrates
measurable improvement over a frozen baseline (O2) under an identical resource
envelope.

### 1.3 Contribution

CYBER-64 contributes a working five-layer system (Section 6) whose distinguishing
idea is the **no-default-pass decision contract**: a five-state verdict machine with
strict precedence (ERROR > FAIL > UNVERIFIABLE > HOLD > PASS) applied uniformly to
requirement findings, KPI verdicts, and the release gate, so that absence of evidence
can never be mistaken for evidence of conformity.

---

## 2. Research questions

| RQ | Question | Answered by |
| :--- | :--- | :--- |
| **RQ1** | Can verification against a graded standard avoid defaulting untestable requirements to pass? | Five-state contract engine; clean workload still HOLDs (§9.3); KPI-1 honestly UNVERIFIABLE (§9.2) |
| **RQ2** | Can the gate run inside continuous delivery and catch post-release drift? | Three-stage drift lifecycle in CI (§9.3); KPI-2 drift-mode detections (§9.2) |
| **RQ3** | Can evidence be made complete and tamper-evident? | Hash-chained vault with Ed25519 anchors; out-of-band verification incl. rejected tamper probe (§9.4) |
| **RQ4** | What improvement does the integrated pipeline deliver over the frozen O2 baseline under the same envelope? | Acceptance campaign KPI-2..6 (§9.2) |
| **RQ5** | Does the system stay correct under failure without losing or duplicating evidence? | Fault-injection suite F1–F5, 5/5 recovered (§9.2, KPI-4) |

## 3. Aim, objectives and scope

**Aim.** Automate application-security verification against a graded standard such
that every verdict is earned, every verdict is reproducible, and the evidence
survives adversarial inspection.

**Objectives.**
1. Select and freeze a bounded, traceable ASVS v5.0.0 subset (12 controls, Levels
   1–3) with immutable content hashes (§7).
2. Build adapters and independent oracles for the mechanically verifiable subset
   (static AST, dynamic HTTP, configuration drift, RBAC, dependency integrity).
3. Integrate verification into CI/CD with release-gate exit codes
   (0 ALLOW / 1 BLOCK / 2 HOLD / 3 ERROR) and a drift lifecycle.
4. Report unautomatable requirements explicitly (O4) and hold releases on them.
5. Produce a hash-chained, signed, exportable evidence package (SIEM retention).
6. Evaluate six KPIs against a frozen O2 baseline with recorded uncertainty.

**Scope and exclusions.** The evaluated scope is a **bounded experimental subset** —
12 defined controls across ASVS L1/L2/L3; it is not, and never claims to be, the
complete ASVS catalog. Results are measured local evidence under the frozen resource
envelope `ENV-O2-CLASS-v1` on a single development machine; no claim is made about
production deployments, other hardware, or the internet at large. The platform is a
prototype that has been validated end-to-end locally (including Docker and
Kubernetes delivery validated statically and by `kubectl kustomize` build), not a
certified product. Two requirements (hardware/FIPS attestation, dual-custody human
audit) are deliberately unverifiable in this environment — that is O4 working as
designed, not a gap.

## 4. Related work (standards background)

Because the project's contract forbids invented literature, this section is grounded
in the primary standards the system actually implements; no empirical claims are made
about third-party tools.

- **OWASP ASVS v5.0.0** [1] defines graded, testable requirements for application
  security with three verification levels. CYBER-64 consumes a bounded subset as its
  requirement source, freezing requirement identity, level, and content hash
  (traceability demanded by C1 of the project rubric).
- **OWASP Top 10:2021** [2] categorizes the most impactful web-application weakness
  classes. The seeded-violation fixture set instantiates real classes from
  A01 Broken Access Control (authentication bypass, path traversal), A03 Injection
  (raw SQL execution with error/stack disclosure), and A05 Security Misconfiguration
  (missing defensive headers, CSP stripped by drift).
- **NIST SP 800-218 (SSDF v1.1)** [3] asks organizations to "prove" that security
  requirements were verified and that evidence is retained. The hash-chained vault
  with signed root anchors and SIEM retention export is this project's answer to the
  evidence-provenance practices (e.g., signing and integrity verification) the SSDF
  describes.
- **RFC 8032 (Ed25519)** [4] specifies the signature scheme used for root anchors.
- **RFC 1918** [5] and **RFC 2606** [6] supply the address-reservation semantics the
  SSRF egress guard and unreachable-target tests rely on.

In contrast with generic SAST/DAST tooling, which reports findings against a target,
CYBER-64's unit of account is the *requirement verdict under a release decision
contract* — findings exist only when traceable to a frozen requirement, and the gate
consumes the full five-state distribution, not a pass count.

## 5. Requirements analysis

### 5.1 Functional requirements (from the capstone brief)

| FR | Requirement | Realization |
| :--- | :--- | :--- |
| FR-1 | Ingest seeded-violation applications as workloads | Bundled reference workload `app/target_service.py` (`WORKLOAD_MODE` clean/vulnerable/drift); frozen fixture manifest `fixtures/seeded_violations.json` |
| FR-2 | Verify any external application/website | Universal target support: identification, route discovery (robots.txt/sitemap/links), SSRF-guarded probes, bounded retries |
| FR-3 | Automated checks for mechanically verifiable requirements | Adapter suite (static/dynamic/hybrid) over the 12-control registry `requirements/requirements.json` |
| FR-4 | Verification integrated into CD; drift detected | `ci/pipeline.py` three-stage lifecycle + release-gate exit codes |
| FR-5 | Unverifiable requirements reported explicitly | Five-state contract; unreachable target ⇒ synthesized ERROR findings per runtime control |
| FR-6 | Complete demonstrable evidence | Hash-chained vault, acceptance packages, report exports (JSON/HTML/PDF), SIEM retention export |

### 5.2 Non-functional requirements (NFR-1..6)

- **NFR-1 No silent loss or duplication** under retries, timeouts, concurrency, or
  partial failure — enforced by the hash-chained vault, journal replay, and
  exactly-once semantics proven by fault tests F3/F5.
- **NFR-2 Observability** — structured logs, Prometheus-style `/metrics`, health and
  degraded-mode endpoints, `cyber64_probe_retries_total` counter.
- **NFR-3 Operability** — version control, regression tests, config validation
  (incl. K8s manifest validator), clean-environment build.
- **NFR-4 Bounded, idempotency-safe retries** — budget 0..5 via
  `CYBER64_PROBE_RETRIES`; GET/HEAD/OPTIONS only; **POST is never retried**.
- **NFR-5 Evidence integrity** — every record hashed; chains anchored by Ed25519
  signatures; production refuses ephemeral signing keys.
- **NFR-6 Reproducibility** — frozen baselines/fixtures with SHA-256 fingerprints;
  one-command acceptance campaign; deterministic fault suite.

### 5.3 Requirement subset selection

The 12 controls span ASVS Levels 1–3 and six verification families: Static AST,
Dynamic HTTP/API, Configuration Drift, Role Authorization (RBAC), Dependency
Integrity, and Hardware/Manual Verification. Two requirements are unautomatable by
design (REQ-UNVERIF-001 FIPS 140-3 HSM attestation; REQ-UNVERIF-002 dual-custody
accredited reviewer) — retained deliberately so O4 has something true to report.
Machine-computed supporting metrics: 10/12 automatable (83.33%).

## 6. System architecture

### 6.1 Five layers

| Layer | Capstone definition | Implementation |
| :--- | :--- | :--- |
| **Ingest** | Seeded-violation applications as targets | `app/target_service.py` (clean/vulnerable/drift) + universal remote-target support |
| **O2** | Automated checks for mechanically verifiable requirements | `verifier/` engine: static/dynamic/hybrid adapters, independent oracles, 12-requirement registry |
| **O3** | Verification integrated into CD; drift detected | `ci/pipeline.py` drift lifecycle + release-gate exit codes (0/1/2/3) |
| **O4** | Unverifiable requirements reported explicitly | Five-state decision contract; ERROR synthesis on unreachable targets |
| **Evidence** | Complete demonstrable result | Hash-chained vault (145 records, 60 signed root anchors, 0 integrity failures), `acceptance/` packages, SIEM export |

### 6.2 Verification flow

Target (bundled or external) → route discovery & pre-flight reachability → adapter
probes (SSRF-guarded, retry-bounded) → findings, each carrying requirement
traceability, reason, and `raw_evidence_ref` → oracle cross-check → five-state
verdict per finding → release-gate evaluation over the finding set and oracle
verdicts → evidence records appended to the hash-chained vault → run report
(JSON/HTML/PDF) + optional SIEM retention package.

### 6.3 Controlled technologies

| Technology | Where demonstrated |
| :--- | :--- |
| CI/CD / DevSecOps | `ci/pipeline.py`, release-gate exit codes, drift lifecycle |
| Python | FastAPI platform + verification engine (3.10+), full pytest suite |
| Security Testing / SIEM | `POST /api/siem/export` (alerts, traces, audit events, response evidence with integrity summary); `GET /api/audit/export` (JSONL/CSV) |
| OAuth / IAM / API Security | Session + Bearer auth, roles, CSRF, RBAC, login throttling, security headers |
| Docker | `docker compose up --build --wait` (production profile), health-gated startup |
| Kubernetes | `k8s/`: 2 Deployments, Services, ConfigMaps, Secret, 3 PVCs, NetworkPolicy with SSRF egress guard (metadata IP + RFC1918 excluded); **12/12 validation checks PASS** incl. real `kubectl kustomize k8s/` build |
| Git / reproducible environments | Versioned repo, pinned dependencies, frozen fixtures/baselines with SHA-256 fingerprints |

Full component detail: [ARCHITECTURE.md](ARCHITECTURE.md).

## 7. Key design decisions

1. **Five-state contract everywhere.** Requirement findings, KPI verdicts, and the
   release gate share PASS/FAIL/UNVERIFIABLE/ERROR/HOLD with precedence
   ERROR > FAIL > UNVERIFIABLE > HOLD > PASS. A missing input resolves to
   UNVERIFIABLE, never PASS (`verifier/policy.py`, `verifier/kpi_contract.py`).
2. **No-default-pass.** The unreachable-target path *synthesizes ERROR findings* for
   every runtime control, so "we couldn't test it" can never render as "it passed".
3. **Oracle independence.** Engine verdicts are never their own ground truth:
   `FixtureTriggerReplayOracle` replays the frozen trigger and checks the observable
   violation signature before crediting a detection (KPI-2/3).
4. **Tamper-evident evidence.** Per-run records form SHA-256 hash chains rooted at a
   genesis hash; each chain closes with an Ed25519-signed root anchor recording
   latest sequence number and hash (`verifier/evidence/vault.py`), giving
   tamper (REG-10) and truncation (REG-11) detection. Production refuses ephemeral
   keys; the signing key enters via environment only and is never committed.
5. **Gate exit-code contract.** 0 ALLOW / 1 BLOCK / 2 HOLD / 3 ERROR, consumed by CI.
   ALLOW additionally requires evaluated oracle verdicts for mandatory PASS findings
   and committed `raw_evidence_ref`s — hence a live clean scan HOLDs honestly while
   three mandatory findings lack evaluated verdicts (§9.5).
6. **Fail-closed delivery.** Docker health gating, K8s manifest validation, and CI
   that treats exit 1/3 as failure and 2 as hold-by-design.
7. **SSRF-safe universal targeting.** Loopback/private/metadata ranges are blocked by
   the egress guard; verifying the embedded workload requires the blessed workload
   port — demonstrated live when an API scan of an unblessed loopback port was
   blocked (§9.3).

## 8. Methodology

The grader-facing methodology is [MEASUREMENT_METHODOLOGY.md](MEASUREMENT_METHODOLOGY.md);
summarized:

- **Comparison structure.** O2 (frozen baseline, `baselines/o2_reference.json`,
  `O2-REFERENCE-v1.0.0`) vs the integrated O3/O4 pipeline, run under the identical
  envelope `ENV-O2-CLASS-v1` (≥1 CPU, ≥512 MB RAM, ≤600 s, Python ≥3.10). The
  baseline is immutable between campaigns; changes require a version bump and dated
  rationale. The campaign records actual `duration_s` and platform facts.
- **Condition-wise measurement.** Metrics are measured per workload mode
  (clean/vulnerable/drift), never blended.
- **Census vs sampling, honestly labeled.** KPI-2/3 are full censuses of the frozen
  7-instance fixture manifest (no sampling uncertainty claimed). KPI-5/6 use n=30
  declared-load trials with Wilson/t-based 95% intervals and nearest-rank
  percentiles.
- **Fault injection.** Deterministic suite F1–F5 against recovery machinery
  (corrupted checkpoint, truncated journal, mid-run crash, evidence tamper, retried
  write).
- **Human-scored KPI.** KPI-1 uses a versioned, anchor-based rubric (0/50/80/100)
  scored by two independent raters with disagreement tolerance; missing sheets are
  UNVERIFIABLE, never a default pass ([RUBRIC.md](RUBRIC.md)).
- **Live end-to-end demonstration.** Executed from a clean extraction of the
  deliverable ZIP on an isolated deployment (dashboard :8010, workload :8011,
  signing key outside the repo). Every step captured as logs/JSON/reports and
  accessibility-tree snapshots; the seeded-violation workload is disclosed as a
  fixture, and the one constructed (non-live) demonstration — the ALLOW policy demo —
  is labeled as such ([demo/DEMO_TRANSCRIPT.md](demo/DEMO_TRANSCRIPT.md)).

## 9. Results

### 9.1 Regression suite (clean environment)

Executed 2026-10-05 from the project virtualenv: **160 passed, 0 failed, 0 skipped**
(7 third-party deprecation warnings; 57.32 s). Coverage includes auth/security,
SSRF safety, evidence vault, KPI contract/engine, release gate, negative tests,
recovery, reporting, SIEM export, fixture isolation, and K8s manifests.

### 9.2 Acceptance campaign (latest: `ACC-20261005-044103-de777c`)

Run 2026-10-05 from the repository (duration 4.802 s; Python 3.14.7; Windows 11;
12 CPUs). All four campaigns recorded in `acceptance/` show identical KPI-2..6
outcomes; the table lists the most recent.

| KPI | Status | Measured result | Baseline (O2) / rule |
| :--- | :--- | :--- | :--- |
| **KPI-1** Rubric automatable-requirements | **UNVERIFIABLE** (expected) | 0/2 valid independent score sheets; supporting metrics: 10/12 automatable (83.33%) | mean ≥ 80, Δ vs 74.0 ≥ +5, |A−B| ≤ 10 |
| **KPI-2** Seeded-violation detection | **PASS** | 7/7 oracle-confirmed (100.0%); relative improvement +42.9% | ≥ 0.735 (O2 0.70 × 1.05) |
| **KPI-3** False-pass rate | **PASS** | 0 false passes across 7 seeded violations; +4.0pp | 0.0 and ≥ O2 0.04 + 3pp |
| **KPI-4** Fault-injection recovery | **PASS** | 5/5 recovered (F1–F5) = 100.0% | ≥ 0.88 (O2 0.85 + 3pp) |
| **KPI-5** Error rate at declared load | **PASS** | 0/30 errors (0.0%); Wilson CI95 [0.000, 0.1135] | ≤ 1.6% (0.8 × O2 0.02) |
| **KPI-6** p95 latency at declared load | **PASS** | **13.285 ms** (mean 8.764, p50 7.924, p99 16.035, sd 2.812, n=30) | ≤ 256 ms (0.8 × O2 320 ms) |

**Overall contract: UNVERIFIABLE** (driven solely by human-gated KPI-1);
**mechanical subtotal KPI-2..6: PASS.** Acceptance criteria: **AC-2, AC-3, AC-4
PASS; AC-1 UNVERIFIABLE** pending rater sheets. Full per-instance oracle rows,
fault observations, uncertainty blocks, and SHA-256s: 
`acceptance/ACC-20261005-044103-de777c/evidence_package.json`.

### 9.3 Live end-to-end demonstration (clean ZIP extraction)

| Demonstration | Observed result | Artifact |
| :--- | :--- | :--- |
| Clean-workload verification | **HOLD** — 10 PASS / 2 UNVERIFIABLE (the two genuine manual requirements hold the release) | `demo/logs/04-verify-cli-clean.log`, `demo/screenshots/02-*.txt` |
| Vulnerable-workload verification | **BLOCK** — 5 FAIL; all five seeded violations detected (debug mode, auth bypass, path traversal, missing headers, raw SQL) | `demo/logs/05-verify-cli-vulnerable.log` |
| Unreachable target (RFC 2606 reserved host) | 3 PASS / **7 ERROR**; gate BLOCK — "Verifier execution error… Pipeline halted." | `demo/logs/07-unreachable-target-error.log` |
| SSRF defense | API scan of non-blessed loopback port blocked by egress guard | `demo/logs/03-verify-clean.log` |
| Drift lifecycle (CI) | stage 1 clean HOLD → stage 2 drift injected **BLOCK (2 violations)** → stage 3 remediated HOLD | `demo/logs/08-drift-lifecycle-allow.log/.json` |
| Pipeline exit code | **exit 2** (HOLD) captured from `run.py --pipeline` | `demo/logs/06-pipeline-hold.log` |
| ALLOW (policy-level, **constructed findings — not a live scan**) | ALLOW/exit 0 for a conforming finding set; reverts to HOLD/exit 2 when one `raw_evidence_ref` is removed | `demo/logs/09-policy-allow-exit0.log` |
| Report export | JSON + HTML + PDF per run | `demo/artifacts/*.report.*` |

Reproduction guide: [DEMO.md](DEMO.md); full transcript with commands and outputs:
[demo/DEMO_TRANSCRIPT.md](demo/DEMO_TRANSCRIPT.md).

### 9.4 Evidence integrity (out-of-band verification)

With the Ed25519 key supplied from outside the repository, the standalone verifier
confirmed: 5 signed hash chains (4 records each) — every signature, content hash,
chain link, sequence order, and root-anchor match (tamper + truncation protections)
— plus 5 SHA-256-stamped records; **a tamper probe on a temporary copy was
rejected** ("Content hash mismatch … stored … ≠ recomputed …"); overall **ALL
INTEGRITY CHECKS PASSED**, exit 0 (`demo/logs/11-evidence-integrity.log`). Vault
state at index generation: **145 records, 60 signed root anchors, 0 integrity
failures** ([EVIDENCE_INDEX.md](EVIDENCE_INDEX.md)).

SIEM retention export from the live session: 16 alerts (2 HIGH, 14 MEDIUM), 70
traces, 2 audit events, 4 evidence records, 0 integrity failures, package SHA-256
stamped (`siem/exports/SIEM-20261004-204017-40be3a.json`).

The acceptance campaign was additionally reproduced live from the demo deployment
(`ACC-20261004-204418-4c2ae7`, duration 1.147 s) with outcomes identical to the
published campaign — reported numbers are reproducible from a clean ZIP deployment.

### 9.5 Negative-test campaign (NT-1..5)

| NT | Failure mode tested | Enforced behaviour |
| :--- | :--- | :--- |
| **NT-1** | Unchecked requirements silently passing | Missing/timeout inputs resolve to UNVERIFIABLE/ERROR, never PASS |
| **NT-2** | Verification only at release | CI drift lifecycle detects configuration drift before the release gate |
| **NT-3** | Findings without requirement traceability | Untraceable findings rejected/blocked by the registry contract |
| **NT-4** | Adversarial trust/identity/authorization bypass | Seeded bypass credential `test-bypass-token` rejected in every mode; acceptance in `vulnerable` mode flagged as authentication bypass |
| **NT-5** | Incorrect deny/revoke/expiry propagation | Revoked tokens fail immediately (no stale-cache authorization) |

### 9.6 Where the system honestly does not pass

- **KPI-1 / AC-1: UNVERIFIABLE** — 0/2 rater sheets; the platform never scores
  itself.
- **Live pipeline HOLDs on a clean workload** (exit 2) because three mandatory PASS
  findings (v5.0.0-13.1.1, v5.0.0-15.3.1, v5.0.0-2.1.1) lack evaluated independent
  oracle verdicts, and the two manual requirements are UNVERIFIABLE. No live path
  in this codebase yields ALLOW; the only ALLOW demonstration is constructed at the
  policy layer and labeled as such. This is fail-closed behavior, reported as such.

## 10. Limitations and threats to validity

- **Construct validity.** The ASVS subset is bounded (12 controls) — adequate to
  exercise every verification family, but not the full catalog; the automatable
  ratio (83.33%) is a property of this subset, not of ASVS in general. KPI-1's
  "automatable requirements" construct is human-scored by design.
- **Internal validity.** The seeded-violation fixtures were authored by the
  implementers; mitigations: the fixture manifest is frozen with a SHA-256 recorded
  in every campaign, and detections are credited only by the independent
  `FixtureTriggerReplayOracle`, never by the engine's own verdict. The virtual
  environment's anyio bytecode cache embeds compile-time paths from the machine
  where the environment was first built; Python validates cached bytecode against
  local source before use (verified read-only), so execution is unaffected and the
  resulting pytest warning paths are cosmetic.
- **External validity.** All measurements ran on one Windows 11 machine (12 CPUs)
  inside `ENV-O2-CLASS-v1`; Docker and Kubernetes delivery are validated statically
  and by `kubectl kustomize` build, not on a live cluster. Declared load is modest
  (30 requests, concurrency 3) — chosen to match the frozen baseline's envelope, not
  to claim internet-scale capacity.
- **Statistical validity.** KPI-2/3/4 are censuses (no sampling uncertainty);
  KPI-5's zero-error estimate carries a Wilson CI95 upper bound of 11.35% at n=30 —
  the honest reading is "no errors observed in 30 trials", not "error rate is
  provably zero at scale".
- **Conclusion validity.** O2 is a frozen baseline defined by the project brief;
  deltas are valid only against that baseline under the stated envelope.

## 11. Ethical considerations

- **No unauthorized scanning.** Universal-target support is bounded by the SSRF
  egress guard (loopback, RFC 1918 private ranges, and cloud metadata endpoints are
  blocked); all verification in this report targets the bundled workload or
  reserved/unreachable names (RFC 2606).
- **No real secrets.** Credentials in the deliverable are documented demo-only
  values (`demo-admin` / `Demo-Capstone!2026`; E2E smoke credential likewise
  documented as such). The Ed25519 signing key is injected via environment at
  runtime and is never committed; shipped evidence contains records and public
  anchors only.
- **No personal data.** Databases and SIEM exports in the deliverable contain
  synthetic run data only; no user data is collected.
- **Honest reporting.** The no-default-pass rule is applied to this report itself:
  KPI-1 is reported UNVERIFIABLE, the ALLOW demonstration is labeled constructed,
  and the seeded workload is disclosed as a fixture.
- **SDG framing.** Per the brief, SDG 16.6 (effective institutions) and SDG 9.5
  (research/technology upgrade) are referenced only as an *enabling contribution*;
  nothing here claims achievement of any UN target.

## 12. Future work

1. Complete KPI-1 with two independent raters to promote AC-1 from UNVERIFIABLE.
2. Extend the requirement catalog beyond the 12-control subset, adding adapters for
   dependency SBOM and container-image verification.
3. Complete evaluated oracle verdicts for the three mandatory PASS findings so a
   live clean workload can earn ALLOW without weakening the gate.
4. Multi-host/distributed verification execution with per-host evidence shards
   anchored to a single root.
5. Longitudinal drift statistics across a fleet of runs; adjudication workflow for
   rater disagreement beyond tolerance.

## 13. Conclusion

CYBER-64 delivers a working, fail-closed platform that binds a graded standard to a
release decision: 10 of 12 controls verify mechanically with independent oracles;
the remaining two hold the release; drift is intercepted in CI; evidence is
hash-chained, Ed25519-anchored, and survives out-of-band verification including a
rejected tamper probe. Against the frozen O2 baseline under the identical envelope,
the five mechanical KPIs all pass — 100% seeded-violation detection with zero false
passes, 100% fault recovery, zero errors and p95 13.285 ms at declared load — while
KPI-1 remains honestly UNVERIFIABLE pending two independent raters. The 160-test
suite passes cleanly. The system's defining property is that it reports exactly what
it measured, including what it could not.

## 14. References

All sources below are primary standards the system implements; no secondary
literature is cited, and no claims are attributed to them beyond their content.

1. OWASP Foundation. *Application Security Verification Standard (ASVS), version 5.0.0.* https://owasp.org/www-project-application-security-verification-standard/
2. OWASP Foundation. *OWASP Top 10:2021.* https://owasp.org/Top10/
3. NIST. *Secure Software Development Framework (SSDF) Version 1.1*, NIST Special Publication 800-218, February 2022. https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218.pdf
4. Josefsson, S., and Liusvaara, I. *Edwards-Curve Digital Signature Algorithm (EdDSA)*, RFC 8032, January 2017. https://datatracker.ietf.org/doc/html/rfc8032
5. Rekhter, Y., et al. *Address Allocation for Private Internets*, RFC 1918, February 1996. https://datatracker.ietf.org/doc/html/rfc1918
6. Eastlake 3rd, D., and Panitz, A. *Reserved Top Level DNS Names*, RFC 2606, June 1999. https://datatracker.ietf.org/doc/html/rfc2606

---

## Appendix A — Reproduce

```powershell
# 1. Environment (clean)
py -3.10 -m venv .venv; ./.venv/Scripts/pip install -r requirements.txt

# 2. Full regression suite (160 passed, 0 failed, 0 skipped)
./.venv/Scripts/python.exe -m pytest -q

# 3. K8s manifests (static + kustomize build, 12/12 checks)
./.venv/Scripts/python.exe scripts/validate_k8s.py

# 4. Acceptance campaign AC-1..4 -> acceptance/<campaign_id>/
./.venv/Scripts/python.exe scripts/run_acceptance_campaign.py

# 5. Regenerate grader evidence index
./.venv/Scripts/python.exe scripts/generate_evidence_index.py

# 6. Live platform (Mission Control on :8000, workload on :8001)
./.venv/Scripts/python.exe run.py --dashboard --port 8000
```

To close AC-1: two independent raters fill `rubric/score_sheets/RATER-A.json` /
`RATER-B.json` per [RUBRIC.md](RUBRIC.md) (anchor-only scoring 0/50/80/100, no
consultation between raters), then re-run step 4 — KPI-1 promotes to
PASS/FAIL/HOLD from the sheets alone. The live end-to-end walkthrough, including
the out-of-band evidence verification with the key held outside the repo, is
[DEMO.md](DEMO.md).
