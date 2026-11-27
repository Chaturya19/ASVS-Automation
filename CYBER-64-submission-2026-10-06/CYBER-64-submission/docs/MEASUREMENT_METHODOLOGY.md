# Measurement Methodology — Six-KPI Contract

This document is the grader-facing methodology for how every KPI number is produced, under which envelope, with what uncertainty, and under which pass rule. Every claim below is implemented in code and reproduced by a single command.

**Reproduce everything:**

```powershell
./.venv/Scripts/python.exe scripts/run_acceptance_campaign.py
```

Artifacts land in `acceptance/<campaign_id>/` (`manifest.json`, `evidence_package.json`, `traces.jsonl`) with a `latest.json` pointer.

---

## 1. Comparison structure (O2 → O3/O4)

The capstone contract compares three layers of the same system:

| Layer | Role | Where |
| :--- | :--- | :--- |
| **O2 reference** | Baseline: automated checks for mechanically verifiable requirements | Frozen constants in `baselines/o2_reference.json` (`O2-REFERENCE-v1.0.0`) |
| **O3 contribution** | Verification integrated into continuous delivery (drift detection) | CI/CD pipeline + acceptance campaign |
| **O4 workflow** | Unverifiable requirements reported explicitly, never default-pass | Five-state contract engine |

**Edit policy:** the O2 baseline is immutable between campaigns. Any change requires a version bump, a dated rationale, and regeneration of the acceptance evidence package. The baseline file is fingerprinted (SHA-256) into every campaign manifest.

## 2. Frozen resource envelope (AC-4)

Both sides of every comparison ran inside `ENV-O2-CLASS-v1`:

- ≥ 1 CPU core, ≥ 512 MB RAM, campaign ≤ 600 s, Python ≥ 3.10.

KPI deltas are only valid inside this envelope; the campaign records the actual `duration_s` and platform facts per run.

## 3. Condition-wise measurement with trials and uncertainty

Per the measurement protocol in `baselines/o2_reference.json`:

- Metrics are measured **condition-wise** (per workload mode: `clean`, `vulnerable`, `drift`), not as a single blended number.
- Where sampling applies (latency, error rates), the platform reports **n**, mean, std-dev, and a two-sided **95% t-based CI** (`mean_ci95`, t-critical table with normal fallback). Percentiles use the **nearest-rank** definition (ceil(p·n)-th smallest).
- Censuses (full enumeration) are reported as such — e.g. KPI-2/3 iterate the *complete* frozen fixture set, so their uncertainty note is "census, no sampling uncertainty" rather than a fabricated CI.

## 4. Oracle independence (no verdict is its own oracle)

The campaign **never trusts an engine verdict as ground truth**. Seeded instances are evaluated against `FixtureTriggerReplayOracle`: it replays the exact trigger request from the frozen manifest, checks the observable `violation_signature` (e.g. HTTP 200 where 401 is required), and only then asks whether the engine's verdict matched. The oracle name and the fixture manifest hash are recorded in the campaign manifest.

## 5. KPI-by-KPI measurement

| KPI | Measurement | Pass rule (from frozen baseline) |
| :--- | :--- | :--- |
| **KPI-1** | Two independent human raters score the versioned rubric (see [RUBRIC.md](RUBRIC.md)). Machine-computed supporting metrics are attached but never replace the score. | mean ≥ 80 AND delta vs O2 (74.0) ≥ +5 AND disagreement ≤ 10 pts. Missing sheets → **UNVERIFIABLE**. |
| **KPI-2** | Full census of the frozen fixture manifest `SEEDED-VIOLATIONS-v1.0.0` (7 instances across `clean`/`vulnerable`/`drift` modes); detection = oracle-confirmed trigger AND engine FAIL on the target requirement. | detection rate ≥ O2 (0.70) × 1.05 relative, or non-inferiority within 2pp **and** ≥ 20% gain on the paired resource KPI (`mean_probe_ms`). |
| **KPI-3** | Same census; a **false pass** is a seeded violation the oracle confirms but the engine reports PASS. | rate = 0.0 AND improvement vs O2 (0.04) ≥ 3pp. Requires versioned fixtures + independent oracle. |
| **KPI-4** | Deterministic fault suite F1–F5 injected against recovery machinery: corrupted checkpoint (fail closed), truncated journal line (skipped, replay continues), mid-run interruption (exactly the pre-crash findings, none lost/duplicated), evidence tamper (caught by vault integrity), retried evidence write (no duplicate index entry). | recovery rate ≥ O2 (0.85) + 3pp, with ≥ 3 faults injected (suite runs all 5). |
| **KPI-5** | Declared load `DECLARED-LOAD-v1` (`baselines/load_profile.json`): 30 requests, concurrency 3, 5 s timeout against `/api/v1/public/info`. Error = non-2xx or transport failure. Proportion CI95 attached. | error rate ≤ 0.80 × O2 (0.02) = 1.6%. |
| **KPI-6** | Same load run; p95 latency (nearest-rank). | p95 ≤ 0.80 × O2 (320 ms) = 256 ms **and** the functional-quality probe must be equal or better (expected status 200 + required fields present). |

## 6. Five-state verdicts and aggregation

Every KPI verdict is one of **PASS / FAIL / UNVERIFIABLE / ERROR / HOLD**:

- `ERROR` — measurement itself failed (e.g. target unreachable) — fail-closed.
- `FAIL` — measured and missed the rule.
- `UNVERIFIABLE` — evidence insufficient to decide (e.g. KPI-1 sheets missing); never a default pass.
- `HOLD` — decided but blocked pending adjudication (e.g. rater disagreement beyond tolerance).
- `PASS` — measured and met the rule.

Aggregation precedence: **ERROR > FAIL > UNVERIFIABLE > HOLD > PASS**. The campaign reports the overall contract for all six KPIs and a `overall_status_mechanical` subtotal over **KPI-2..KPI-6 only** (KPI-1 is human-gated by design, so it cannot be allowed to hide a mechanical failure — and equally, mechanical passes cannot silently promote KPI-1).

## 7. No-default-pass enforcement

- Missing inputs, unreachable targets, absent sheets, or incomplete campaigns resolve to UNVERIFIABLE/ERROR — never PASS.
- The unreachable-target path synthesizes explicit ERROR findings for every runtime control (see `verifier/dynamic_analyzer.py`), so "we couldn't test it" can never look like "it passed".
- Probe retries (NFR-4) are bounded (default budget 2, env `CYBER64_PROBE_RETRIES`, capped 0..5), idempotency-safe (GET/HEAD/OPTIONS only — POST is never retried), and counted in the metric `cyber64_probe_retries_total` so retried traffic is observable, not silent.

## 8. Acceptance criteria mapping (AC-1..4)

| AC | Definition | Evidence |
| :--- | :--- | :--- |
| **AC-1** | Mechanical verification improvement over frozen O2 | KPI-1 verdict (+ machine-computed supporting metrics) |
| **AC-2** | Seeded-violation detection and false-pass elimination | KPI-2 / KPI-3 verdicts + per-instance oracle rows |
| **AC-3** | Complete, integrity-verified evidence package | Manifest + traces + evidence vault integrity (0 failures) |
| **AC-4** | Declared-load performance envelope and resource bounds | KPI-5 / KPI-6 verdicts + `resource_envelope` block |

Additional capability: KPI-4 (fault-recovery) is measured inside the same campaign, and the **SIEM export** (`POST /api/siem/export`) packages alerts, traces, and response evidence with a verified integrity summary for retention (controlled technology: Security Testing/SIEM).
