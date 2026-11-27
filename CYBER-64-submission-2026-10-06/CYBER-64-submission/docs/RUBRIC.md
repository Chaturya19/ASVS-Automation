# Automation Rubric (KPI-1) — Grader Guide

**Rubric artifact:** [`rubric/automation_rubric.json`](../rubric/automation_rubric.json) — `AUTOMATION-RUBRIC-v1.0.0`, frozen 2026-10-04.
**Score sheets:** [`rubric/score_sheets/RATER-A.json`](../rubric/score_sheets/RATER-A.json), [`rubric/score_sheets/RATER-B.json`](../rubric/score_sheets/RATER-B.json) — shipped as blank templates.
**Contract engine:** [`verifier/kpi_contract.py`](../verifier/kpi_contract.py) → `evaluate_kpi1()`.

---

## 1. What KPI-1 measures

KPI-1 answers: *how much of the requirement set is mechanically automatable, judged on a versioned criterion-anchored rubric?* It is the only human-scored KPI; the platform never fabricates a score. The contract engine consumes the two filled sheets and machine-computed supporting metrics, then emits a five-state verdict (PASS / FAIL / UNVERIFIABLE / ERROR / HOLD).

## 2. Scoring scale and anchors

Every criterion is scored at one of four **named anchors only** — no intermediate values:

| Anchor | Meaning |
| :--- | :--- |
| **0** | Absent — capability does not exist. |
| **50** | Partial — present but manual, incomplete, or unreliable. |
| **80** | Meets threshold — fully mechanical for the covered scope with recorded evidence. |
| **100** | Exceeds — additionally proven by negative tests / independent checks and traceable end-to-end. |

Each criterion carries its own anchor definitions (e.g. C4/100 requires a tamper-evident chain with a signed root anchor). Raters must read the per-criterion anchors in the JSON rubric before scoring.

## 3. Criteria

| ID | Criterion | What a high score requires |
| :--- | :--- | :--- |
| **C1** | Requirement Identification & Freeze | Complete requirement set, stable IDs, recorded version + freeze date, immutable content hash, traceability to the source standard clause. |
| **C2** | Machine-Checkable Oracle Contract | Per-requirement expected-result contract checked by a machine evaluator independent of the implementation; 100 adds validated oracle independence with cross-checked verdicts. |
| **C3** | Deterministic Execution | Automated, repeatable execution with per-check durations; 100 adds repeated-trial stability with dispersion statistics. |
| **C4** | Evidence Traceability | Per-finding evidence records with integrity hashing; 100 adds a tamper-evident chain with signed root anchor and bidirectional requirement→test→adapter links. |
| **C5** | Failure Semantics & No-Default-Pass | Explicit five-state routing; unverifiable items hold the release; 100 adds negative tests proving each failure path. |

## 4. Aggregation and pass rule

- **Rater total** = mean of the five criterion anchor scores (0..100).
- **Minimum 2 independent raters.** Raters must not consult each other's scores.
- **Disagreement tolerance:** |rater A − rater B| ≤ **10 points**.
- **KPI-1 PASS** iff:
  1. `mean(rater totals) ≥ 80`, **and**
  2. `mean(rater totals) − score_O2 ≥ +5 points` (frozen O2 score: **74.0**, see `baselines/o2_reference.json`), **and**
  3. `|rater A − rater B| ≤ 10`.
- **UNVERIFIABLE** — fewer than 2 valid, completed independent sheets. Never a default pass.
- **HOLD** — disagreement beyond tolerance, pending adjudication.

The engine records per-rater totals, the agreement delta, trials (`n_raters`), and the arithmetic in the verdict reason so the result is reproducible from the sheets alone.

## 5. How to score (rater workflow)

1. Copy the template sheets if starting fresh; open `rubric/score_sheets/RATER-A.json` (and RATER-B) and set `"completed": true`.
2. For each of C1..C5, set `score` to exactly one of `0 / 50 / 80 / 100`, and fill the matching `justifications.Cx` string citing where the evidence lives (file path, campaign ID, test name — see the evidence pointers below).
3. The engine computes each rater total as the mean of the five criterion anchors; `rater_total`, if present in a sheet, is informational only and is not used by the engine.
4. Record a one-line independence attestation in `comments` (e.g. "Scored independently on 2026-10-05; I did not view or discuss the other rater's sheet or scores."). Raters must not inspect the other rater's sheet before completing their own. Raters should not be the implementers of the artifact they are scoring.
5. Run the evaluation:

```powershell
# in-process evaluation used by the acceptance campaign
./.venv/Scripts/python.exe -c "from verifier.kpi_contract import load_o2_baseline, evaluate_kpi1; \
from verifier.rubric import score_rubric; \
b=load_o2_baseline(); print(evaluate_kpi1(score_rubric(), b).to_dict())"
```

6. Re-run the acceptance campaign (`scripts/run_acceptance_campaign.py`) so the evidence package embeds the scored KPI-1 verdict. AC-1 promotes from UNVERIFIABLE to PASS/FAIL/HOLD based on the sheets.

### 5.1 Where the evidence lives (per criterion)

| Criterion | Primary evidence to inspect |
| :--- | :--- |
| **C1** Requirement freeze | `requirements/requirements.json` (IDs, levels, freeze metadata); SHA-256 fingerprints in [EVIDENCE_INDEX.md](EVIDENCE_INDEX.md) §6 |
| **C2** Oracle contract | `fixtures/seeded_violations.json` (trigger/signature per instance); per-instance `oracle_confirmed` rows in `acceptance/<campaign>/evidence_package.json` (KPI-2) |
| **C3** Deterministic execution | KPI-6 uncertainty block (mean/p50/p95/p99/std over 30 trials) in the campaign evidence package; repeat `scripts/run_acceptance_campaign.py` and compare |
| **C4** Evidence traceability | `evidence/` vault records + `root_anchors.jsonl`; out-of-band verification transcript `docs/demo/logs/11-evidence-integrity.log`; verifier `docs/demo/verify_evidence_demo.py` |
| **C5** Failure semantics | `tests/test_negative_nt.py` (NT-1..5); unreachable-target ERROR path `docs/demo/logs/07-unreachable-target-error.log`; pipeline HOLD exit 2 `docs/demo/logs/06-pipeline-hold.log` |

## 6. Provenance of the O2 anchor (74.0)

The frozen O2 score is recorded in `baselines/o2_reference.json` (`kpis.KPI-1.score_o2 = 74.0`) with the standard edit policy: immutable between campaigns; any change requires a version bump, dated rationale, and regeneration of the acceptance package. If the course fixed a different O2 number, edit only the baseline file — every downstream verdict recomputes automatically.
