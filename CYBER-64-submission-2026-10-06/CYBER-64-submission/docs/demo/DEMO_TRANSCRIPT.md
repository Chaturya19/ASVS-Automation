# CYBER-64 — Live End-to-End Demo Transcript

**Date of execution:** 2026-10-05, 01:55–02:15 IST (server-side timestamps 2026-10-04 20:35–20:44 UTC)
**Execution host:** local development machine, Windows 10 (x64)
**Everything recorded here is a LIVE execution.** No log, JSON, report, or screenshot in this
directory is pre-generated or synthetic. Each entry lists the exact command, the captured
output file, and the observed result.

**Target workload disclosure:** the application under verification in every step below is the
**bundled seeded-violation reference workload** shipped in the deliverable (`app/target_service.py`).
Its `vulnerable` mode contains **deliberately seeded violations** (debug mode, auth-bypass
credential, path traversal, missing security headers, raw SQL) — this is the test fixture the
platform is designed to detect, not a real production application. The platform also supports
verifying any external live web application; that capability is exercised in the regression
suite, not in this transcript.

**Demo deployment:** the deliverable ZIP was extracted to
`%TEMP%\cyber64-demo-run\CYBER-64-platform` and run from there, with:
- Dashboard on `http://127.0.0.1:8010`, embedded workload on `http://127.0.0.1:8011`
- `CYBER64_SIGNING_KEY` pointing at a demo Ed25519 key stored **outside the repository**
- `CYBER64_ENV=development` (the vault refuses to start on an ephemeral key in production)
- Initial admin account bootstrapped via `POST /api/auth/register`:
  `demo-admin` / `Demo-Capstone!2026` (demo-only credential; never a real secret)

**Screenshot format disclosure:** GUI captures in `screenshots/` are full accessibility-tree
snapshots of the live rendered dashboard (the capture environment had no visible browser
viewport for PNG export). They record the exact text, statuses, hashes, and counts the GUI
displayed at capture time. `docs/DEMO.md` includes a 5-minute manual procedure to produce
PNG screenshots of the same views.

---

## Step map (review item 4, eight required demonstrations)

| # | Required demonstration | Where it happened | Verdict shown |
| :- | :--- | :--- | :--- |
| 1 | Start clean | `logs/01-server-start-clean.log` | platform + workload healthy |
| 2 | Authenticate | `logs/02-auth.log` | ADMIN session established |
| 3 | Verify clean workload | `logs/04-verify-cli-clean.log`, `screenshots/02-dashboard-o4-verification.snapshot.txt` | **HOLD** — 10 PASS / 2 UNVERIFIABLE |
| 4 | Verify vulnerable workload, findings detected | `logs/05-verify-cli-vulnerable.log` | **BLOCK** — 5 FAIL (all 5 seeded violations) |
| 5 | Show evidence | `logs/11-evidence-integrity.log`, `screenshots/04-evidence-panel.snapshot.txt`, `artifacts/` | all chains + signatures valid |
| 6 | Show UNVERIFIABLE / ERROR | `logs/04` (2 UNVERIFIABLE), `logs/07-unreachable-target-error.log` (7 ERROR) | never default-pass |
| 7 | Gate ALLOW / BLOCK / HOLD / ERROR | `logs/05` BLOCK, `logs/06` HOLD exit 2, `logs/07` ERROR findings, `logs/09` ALLOW exit 0, `logs/08` drift lifecycle | full four-verdict contract |
| 8 | Export report + verify integrity | `artifacts/*.report.{json,html,pdf}`, `logs/10-siem-export.log`, `logs/11-evidence-integrity.log` | 0 integrity failures + tamper rejected |

---

## Step 1 — Start clean

```
python run.py --dashboard --port 8010 --workload-port 8011
```
- `logs/01-server-start-clean.log` — full startup output: database migrations applied,
  workload daemon started on 8011, Mission Control on 8010, PBKDF2 auth banner.
- Workload mode at start: `clean`.

## Step 2 — Authenticate

```
POST /api/auth/register  {"username":"demo-admin","password":"Demo-Capstone!2026", ...}
GET  /api/auth/status
```
- `logs/02-auth.log` — first-user bootstrap, role ADMIN, session cookie + CSRF token
  issued, `GET /api/auth/status` returns authenticated ADMIN.

## Step 3 — Verify the clean workload

Two complementary runs:

**API path (`logs/03-verify-clean.log`, `03-verify-clean.json`)** — `POST /api/verify`
against `http://127.0.0.1:8011` (a loopback address that is **not** the blessed 8001 port):
the SSRF defense (`verifier/security/ssrf.py`) blocks the loopback target by design —
3 PASS / 7 ERROR, gate BLOCK. This is the guard working, and is retained as the
SSRF-defense demonstration.

**In-process CLI path (`logs/04-verify-cli-clean.log`)** — `WORKLOAD_MODE=clean python run.py --cli`:
- Run ID `RUN-20261004-203549-7fcda6`
- **HOLD — "Requirements could not be mechanically verified (2 UNVERIFIABLE). Deployment held for manual review."**
- 10 PASS / 0 FAIL / 2 UNVERIFIABLE
- The two UNVERIFIABLE findings are genuine: REQ-UNVERIF-001 (FIPS 140-3 HSM hardware
  attestation unavailable in this environment) and REQ-UNVERIF-002 (dual-custody audit
  requires an accredited human reviewer). Fail-closed: a clean workload still HOLDs.
- Note: `--cli` always exits 0; the process exit-code contract belongs to the pipeline (Step 7).

The GUI shows the same run: `screenshots/02-dashboard-o4-verification.snapshot.txt`
(verification matrix with per-requirement status, observed reason, and SHA-256 per finding).

## Step 4 — Verify the vulnerable workload (seeded violations)

```
WORKLOAD_MODE=vulnerable python run.py --cli      # mode switch is also available via POST /api/mode
```
- `logs/05-verify-cli-vulnerable.log` — Run ID `RUN-20261004-203605-2246ec`
- **BLOCK — "Critical security violation detected (1 critical requirements failed). Immediate deployment block."**
- 5 PASS / 5 FAIL / 2 UNVERIFIABLE. All five seeded violations detected:

| Requirement | Detection reason (abbreviated) |
| :--- | :--- |
| REQ-CONF-001 | Production debug mode is active |
| REQ-AUTH-001 | Authentication bypass: credential 'test-bypass-token' accepted |
| REQ-AC-002 | Path traversal succeeded (HTTP 200) |
| REQ-CONF-002 | Missing mandatory defensive headers |
| REQ-INP-001 | SQL injection payload executed raw |

## Step 5 — Show the evidence

- `screenshots/04-evidence-panel.snapshot.txt` — Cryptographic Evidence Vault GUI: every
  record's operation, timestamp, SHA-256 hash and live "✔️ SHA-256 Valid" status.
- `logs/11-evidence-integrity.log` — out-of-band verification (Step 8) proves the same
  records cryptographically.
- `artifacts/` — exported run reports (JSON + HTML + PDF) and the SIEM retention package.

## Step 6 — Show UNVERIFIABLE and ERROR (no default pass)

- **UNVERIFIABLE:** the clean run (Step 3) — 2 requirements that cannot be mechanically
  verified HOLD the deployment instead of defaulting to PASS.
- **ERROR:** `logs/07-unreachable-target-error.log` — `POST /api/verify` against
  `http://cyber64-does-not-exist.invalid:8080/` (RFC 2606 reserved, unresolvable):
  static checks still PASS, but all 7 runtime controls resolve to **ERROR**
  ("SSRF Protection Blocked Target / DNS resolution failed"), gate BLOCK —
  "Verifier execution error encountered (7 errors). Pipeline halted." A dead target can
  never produce a pass.

## Step 7 — Demonstrate the gate contract (ALLOW / BLOCK / HOLD / ERROR)

| Verdict | Demonstration | Artifact |
| :--- | :--- | :--- |
| **BLOCK (exit 1)** | vulnerable workload scan | `logs/05-verify-cli-vulnerable.log` |
| **HOLD (exit 2)** | `python run.py --pipeline` on the demo deployment — "Mandatory PASS findings lack an evaluated independent oracle verdict", **exit code 2 captured** | `logs/06-pipeline-hold.log` |
| **ERROR findings** | unreachable-target run | `logs/07-unreachable-target-error.log` |
| **ALLOW (exit 0)** | policy-level demonstration (`docs/demo/policy_allow_demo.py`): the gate grants ALLOW/exit 0 for a fully conforming finding set, then reverts to HOLD/exit 2 the moment one committed evidence reference is removed — fail-closed by construction. **Scope label: constructed findings at the policy layer, not a live workload scan.** No live path on this codebase produces ALLOW because three mandatory PASS findings honestly lack evaluated oracle verdicts. | `logs/09-policy-allow-exit0.log` |
| **Drift lifecycle** | `POST /api/lifecycle/drift-demo`: stage 1 clean **HOLD** → stage 2 drift injected **BLOCK (2 violations)** → stage 3 remediated **HOLD** | `logs/08-drift-lifecycle-allow.log/.json` |

## Step 8 — Export the report and verify evidence integrity

**Report export** — run reports are written per run; representative copies in `artifacts/`:
`RUN-20261004-203350-4c0636.report.{json,html,pdf}` (SSRF-blocked API run),
`RUN-20261004-203828-89a4ea.report.{json,html,pdf}` (unreachable-target ERROR run),
`RUN-c13a178b.report.{json,html,pdf}` (drift stage-3 remediated run),
`RUN-1d12ec83.report.json` (drift stage-2 BLOCKED run).

**SIEM export** (`logs/10-siem-export.log`, `10-siem-export.json`,
`artifacts/SIEM-20261004-204017-40be3a.json`) — `POST /api/siem/export`:
16 alerts (2 HIGH, 14 MEDIUM), 70 traces, 2 audit events, 4 evidence records,
**0 evidence integrity failures**, package SHA-256 stamped and retained at
`siem/exports/SIEM-20261004-204017-40be3a.json`.

**Independent evidence integrity verification** (`docs/demo/verify_evidence_demo.py`,
log `logs/11-evidence-integrity.log`) — the Ed25519 signing key is supplied from **outside
the repository**, so verification is out-of-band:
- 5 signed hash chains (4 records each) — every Ed25519 signature, content hash, chain
  linkage and sequence order verified; every chain matches its signed root anchor
  (REG-10 tamper / REG-11 truncation protections) and anchor `key_id` matches.
- 5 hash-stamped records (CLI-run and SIEM records) — SHA-256 recomputed and matched.
- **Tamper probe:** one record modified in a temporary copy → rejected with
  "Content hash mismatch … stored … != recomputed …". The real vault was untouched.
- Overall: **ALL INTEGRITY CHECKS PASSED** (exit code 0).

---

## Bonus live step — acceptance campaign reproduced from the demo deployment

`logs/12-acceptance-campaign-live.log` — `POST /api/acceptance/run` against the demo
deployment (fresh database, no prior campaign):

- Campaign `ACC-20261004-204418-4c2ae7`, duration 1.147 s
- **KPI-1 UNVERIFIABLE** (0/2 valid independent rater sheets — honest, by design)
- **KPI-2 PASS** (7/7 seeded violations detected, 0 false passes)
- **KPI-3 PASS** (0 false passes)
- **KPI-4 PASS** (5/5 injected faults recovered)
- **KPI-5 PASS** (0/30 errors at declared load)
- **KPI-6 PASS** (p95 latency within threshold)
- Overall: **UNVERIFIABLE** (driven solely by the human-gated KPI-1);
  mechanical subtotal KPI-2..6: **PASS**; AC-2/3/4 PASS, AC-1 UNVERIFIABLE.

This matches the published campaign `ACC-20261004-120804-7c6f0a` in
`docs/FINAL_REPORT.md` — the reported numbers are reproducible from a clean deployment
of the ZIP.

GUI proof: `screenshots/03-kpi-panel.snapshot.txt` (before: all KPIs HOLD, "Campaign none
yet") vs `screenshots/05-kpi-panel-after-live-campaign.snapshot.txt` (after: campaign ID
visible, KPI-1 UNVERIFIABLE, KPI-2..6 PASS, AC table populated).

---

## Environment & tooling notes

- Python: project virtual environment (`.venv`), pinned `requirements.txt`.
- The demo signing key lives at `%TEMP%\cyber64-demo-run\demo_signing_key.txt` —
  **outside the repository** and never shipped. The shipped archive contains no private
  keys; evidence records and public anchors only.
- Exit-code capture: `PIPELINE_EXIT_CODE=2` / `VERIFY_EXIT_CODE=0` lines inside the logs
  are the literal `$?` captures from the executing shell.
