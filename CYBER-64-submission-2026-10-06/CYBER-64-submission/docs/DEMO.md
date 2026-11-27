# CYBER-64 — Live Demo Guide (Reproduction)

This guide reproduces the full live demonstration captured in
[`docs/demo/DEMO_TRANSCRIPT.md`](demo/DEMO_TRANSCRIPT.md). Everything below runs from a
fresh extraction of the release ZIP; no prior state is required.

The target of every verification step is the **bundled seeded-violation reference workload**
(`app/target_service.py`) — a deliberately vulnerable test fixture with three modes
(clean / vulnerable / drift). Seeded violations are labeled per finding; they are the
detection test, not real incidents. Verifying an external application is also supported
(enter its URL in the GUI); that path is exercised by the regression suite.

## 0. Prerequisites

```powershell
py -3.10 -m venv .venv
./.venv/Scripts/pip install -r requirements.txt
```

Generate a demo Ed25519 signing key and keep it OUTSIDE the repository:

```powershell
./.venv/Scripts/python.exe -c "import secrets; print(secrets.token_hex(32))" > ..\demo_signing_key.txt
```

## 1. Start the platform

```powershell
$env:CYBER64_SIGNING_KEY = (Get-Content ..\demo_signing_key.txt)
$env:CYBER64_ENV = "development"
./.venv/Scripts/python.exe run.py --dashboard --port 8010 --workload-port 8011
```

Open `http://127.0.0.1:8010` → the login page appears (PBKDF2-HMAC-SHA256, 600k iterations).

## 2. Authenticate

Click **Create Account** (first user bootstraps as ADMIN) — or via API:

```powershell
curl.exe -X POST http://127.0.0.1:8010/api/auth/register -H "Content-Type: application/json" `
  -d '{\"username\":\"demo-admin\",\"password\":\"Demo-Capstone!2026\",\"name\":\"Demo Admin\"}' -c cookies.txt
```

Log in through the GUI with the same credentials → Mission Control dashboard loads.

## 3. Verify the clean workload

In the GUI (**Security Verification O4** panel), target URL `http://127.0.0.1:8011`, click
**Run Full Security Verification**. Expected live result: **HOLD** — 10 PASS / 2
UNVERIFIABLE (FIPS 140-3 HSM attestation; dual-custody human audit). Unverifiable checks
never default to PASS, so a clean workload still holds the deployment.

Via CLI (in a second terminal):

```powershell
./.venv/Scripts/python.exe run.py --cli
```

## 4. Verify the vulnerable (seeded-violation) workload

Click **Violations** in the GUI mode selector (or `POST /api/mode {"mode":"vulnerable"}`),
then re-run verification. Expected live result: **BLOCK** — 5 FAIL covering every seeded
violation (debug mode, auth-bypass credential, path traversal, missing security headers,
raw SQL injection).

## 5. Show the evidence

Open the **Cryptographic Evidence** panel: every record shows its operation, timestamp,
SHA-256 hash and live integrity status. Out-of-band verification with the external key:

```powershell
$env:CYBER64_SIGNING_KEY = (Get-Content ..\demo_signing_key.txt)
./.venv/Scripts/python.exe docs\demo\verify_evidence_demo.py evidence ..\demo_signing_key.txt
```

Expected: all hash chains and Ed25519 signatures valid against their root anchors, and a
tamper probe on a temporary copy rejected.

## 6. Show UNVERIFIABLE / ERROR

- UNVERIFIABLE: visible in the clean run (Step 3).
- ERROR: run verification with target URL `http://cyber64-does-not-exist.invalid:8080/`
  (RFC 2606 reserved). All runtime controls resolve to ERROR; the gate halts. A dead
  target can never yield a pass.

## 7. Demonstrate the gate contract

| Verdict | Command / action |
| :--- | :--- |
| HOLD (exit 2) | `./.venv/Scripts/python.exe run.py --pipeline; echo "exit=$LASTEXITCODE"` |
| BLOCK (exit 1) | set workload to `vulnerable`, then run the pipeline |
| ERROR findings | Step 6 unreachable-target run |
| ALLOW (exit 0) | policy-level: `./.venv/Scripts/python.exe docs\demo\policy_allow_demo.py` — constructed conforming finding set grants ALLOW/exit 0; removing one evidence reference reverts to HOLD/exit 2. Clearly a policy demonstration, not a live scan. |
| Drift lifecycle | GUI **CI/CD Continuous Delivery O3** panel → drift lifecycle demo (clean HOLD → drift BLOCK → remediated HOLD) |

## 8. Export reports + SIEM package

- Reports: download links on each run in the GUI (JSON / HTML / PDF), or
  `GET /api/reports/{run_id}.report.pdf`.
- SIEM retention: `POST /api/siem/export` → retained package with alerts, traces, audit
  events and integrity counts; downloadable from the KPI panel's **Export SIEM Package**.

## 9. Run the acceptance campaign live

GUI **Quantitative KPIs** panel → **Run Acceptance Campaign** (or
`POST /api/acceptance/run`). Expected: KPI-1 UNVERIFIABLE (0/2 rater sheets — honest),
KPI-2..6 PASS, AC-2/3/4 PASS, AC-1 UNVERIFIABLE. The panel flips from "Campaign none yet"
to the measured results, proving the published numbers reproduce from a clean deployment.

## 10. Capture PNG screenshots

The archived evidence uses accessibility-tree snapshots (text-exact) because the capture
environment had no visible browser viewport. To produce PNGs of the same views on any
machine with the platform running:

1. `http://127.0.0.1:8010/login` — login view
2. After login — O4 dashboard with the verification matrix
3. **Quantitative KPIs** panel — KPI-1 UNVERIFIABLE row (before and after running the
   acceptance campaign)
4. **Cryptographic Evidence** panel — hash-valid evidence table

Use the OS screenshot tool (Win+Shift+S) or any browser capture; each view also carries
the run ID / campaign ID in-page so the screenshot self-identifies.

## Expected results summary (what a correct run proves)

| Demonstration | Expected verdict |
| :--- | :--- |
| Clean workload | HOLD (10 PASS / 2 UNVERIFIABLE) |
| Vulnerable workload | BLOCK (5 FAIL — every seeded violation detected) |
| Unreachable target | 7 ERROR findings, gate halted |
| Pipeline on clean | HOLD, exit code 2 |
| Policy ALLOW demo | ALLOW exit 0 → HOLD exit 2 after removing one evidence ref |
| Evidence integrity | all chains/signatures/anchors valid; tamper rejected |
| Acceptance campaign | KPI-1 UNVERIFIABLE; KPI-2..6 PASS; 7/7 detections; 0 false passes; 5/5 faults |

If any of these differs, that is a finding — the platform is fail-closed by design.
