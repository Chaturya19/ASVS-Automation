# Limitations Statement — CYBER-64 Submission

This statement bounds every claim made in the deliverable. The detailed analysis is
[FINAL_REPORT.md §10](docs/FINAL_REPORT.md) (threats to validity); this is the
submission-level summary.

1. **Bounded ASVS scope.** Verification covers a bounded experimental subset of
   OWASP ASVS v5.0.0 — 12 defined controls across Levels 1–3 spanning static AST,
   dynamic HTTP/API, configuration drift, RBAC, dependency integrity, and
   manual/hardware verification. This is **not** the complete ASVS catalog and is
   never presented as such; the 83.33% automatable ratio is a property of this
   subset, not of the standard.

2. **KPI-1 is not scored.** KPI-1 (rubric for mechanically automatable requirements)
   requires two independent human raters. No rater sheet has been completed, so KPI-1
   and AC-1 are **UNVERIFIABLE** in every shipped campaign. No reviewer score was
   fabricated or claimed. Closing it requires two raters filling
   `rubric/score_sheets/RATER-A.json` / `RATER-B.json` per `docs/RUBRIC.md`, then
   re-running `scripts/run_acceptance_campaign.py`.

3. **Prototype, locally validated.** CYBER-64 is a validated prototype, not a
   certified product. All measurements were taken on a single development machine
   (Windows 11, 12 CPUs, Python 3.14.7) inside the frozen resource envelope
   `ENV-O2-CLASS-v1`. Docker delivery is health-gated; Kubernetes manifests are
   validated statically and by `kubectl kustomize` build (12/12 checks) but the
   system was not exercised on a live cluster.

4. **No live ALLOW.** No live workload path in this codebase produces a release-gate
   ALLOW: three mandatory PASS findings lack evaluated independent oracle verdicts
   and two requirements are honestly UNVERIFIABLE, so live clean runs HOLD (exit 2).
   The only ALLOW demonstration is a constructed policy-level script
   (`docs/demo/policy_allow_demo.py`), clearly labeled as such.

5. **Load profile and statistics.** Declared load is 30 requests at concurrency 3
   (matching the frozen baseline envelope) — not a claim of internet-scale capacity.
   KPI-5's "0 errors" is "zero errors observed in 30 trials" (Wilson CI95 upper
   bound 11.35%); KPI-2/3/4 are censuses of frozen fixture/fault suites. Baseline
   (O2) numbers come from the frozen brief-defined baseline file, not from
   measurements on this machine.

6. **Demonstration disclosure.** The application under verification in the demo is
   the bundled seeded-violation reference workload (a fixture designed to be
   detected), not a real production application. GUI captures are accessibility-tree
   snapshots of the live dashboard (PNG procedure in `docs/DEMO.md`). The one
   simulated scenario (policy ALLOW) is labeled. Nothing pre-generated is presented
   as live execution: `docs/demo/DEMO_TRANSCRIPT.md` records the actual commands,
   outputs, and observed results of the live session.

7. **Known cosmetic issue.** The shipped virtual environment is not part of the
   archive; a fresh `.venv` built from `requirements.txt` reproduces all results. On
   the development machine, pytest prints third-party deprecation warnings whose
   file paths reference the machine where the environment was first built — Python
   validates cached bytecode against local source before executing it, so this is
   cosmetic and does not affect results (160/160 tests pass).

8. **Excluded from this submission** (per submission policy): local databases, the
   runtime recovery journal, stale generated run reports, temporary files, virtual
   environments, and all signing secrets (the Ed25519 private key is injected at
   runtime via `CYBER64_SIGNING_KEY` and is never stored in the repository or
   archive). Shipped credentials are documented demo-only values.
