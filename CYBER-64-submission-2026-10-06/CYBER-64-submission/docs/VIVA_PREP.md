# Viva / Presentation Preparation — CYBER-64

Companion to [FINAL_REPORT.md](FINAL_REPORT.md). Everything here is an honest answer
the artifacts in this repository can support. If a question is not on this sheet,
fall back to the same rule: answer from the artifact, or say it is out of scope.

---

## 1. The one-minute summary

CYBER-64 automates application-security verification against a bounded 12-control
OWASP ASVS v5.0.0 subset, with a five-state decision contract
(PASS / FAIL / UNVERIFIABLE / ERROR / HOLD) in which **nothing passes by default**:
unverifiable requirements hold the release, unreachable targets synthesize ERROR
findings, and every verdict lands in a hash-chained, Ed25519-anchored evidence vault
that a grader can verify out-of-band. In the latest acceptance campaign the five
mechanical KPIs all PASS and the human-scored KPI-1 is honestly UNVERIFIABLE pending
two independent raters.

## 2. Numbers to know cold

| Fact | Value | Source |
| :--- | :--- | :--- |
| ASVS controls (bounded subset) | 12, Levels 1–3 | `requirements/requirements.json` |
| Automatable / manual split | 10 / 2 (83.33%) | KPI-1 supporting metrics |
| Regression suite | **160 passed, 0 failed, 0 skipped** (57.32 s) | run 2026-10-05 |
| Latest campaign | `ACC-20261005-044103-de777c` | `acceptance/` |
| KPI-2 detection | 7/7 = 100%, +42.9% vs O2 | campaign evidence package |
| KPI-3 false passes | 0 (target: 0), +4.0pp | campaign evidence package |
| KPI-4 fault recovery | 5/5 (F1–F5) | campaign evidence package |
| KPI-5 error rate | 0/30 (Wilson CI95 upper 11.35%) | campaign evidence package |
| KPI-6 latency | p95 **13.285 ms** (mean 8.764, n=30) | campaign evidence package |
| KPI-1 | **UNVERIFIABLE — 0/2 rater sheets** | `rubric/score_sheets/` |
| Evidence vault | 145 records, 60 signed root anchors, 0 integrity failures | [EVIDENCE_INDEX.md](EVIDENCE_INDEX.md) |
| Release-gate exit codes | 0 ALLOW / 1 BLOCK / 2 HOLD / 3 ERROR | `ci/pipeline.py` |
| K8s validation | 12/12 checks incl. `kubectl kustomize` build | `scripts/validate_k8s.py` |

## 3. Ten-minute live demo script

Follow [DEMO.md](DEMO.md) exactly; it is the tested path. Suggested arc:

1. **Start clean** — `python run.py --dashboard --port 8000` (workload on 8001).
2. **Authenticate** — demo-only credential, called out as such.
3. **Clean workload** — verdict **HOLD**: 10 PASS / 2 UNVERIFIABLE. Point at the two
   manual requirements (FIPS HSM attestation, dual-custody reviewer) — this is O4.
4. **Vulnerable workload** — verdict **BLOCK**: all five seeded violations detected
   (debug mode, auth bypass, path traversal, missing headers, raw SQL).
5. **Evidence panel** — per-record SHA-256 with live validity badges.
6. **Out-of-band integrity** — run `docs/demo/verify_evidence_demo.py` with the key
   held outside the repo; mention the rejected tamper probe.
7. **Unreachable target** — 7 ERROR findings, gate BLOCK — "couldn't test" ≠ "passed".
8. **Pipeline exit code** — `run.py --pipeline` → exit 2 (HOLD).
9. **KPI panel** — run the acceptance campaign live; KPI-1 UNVERIFIABLE, KPI-2..6 PASS.
10. **Close on the honesty rule** — "The system's defining property is that it
    reports what it measured, including what it could not."

Reference transcript with captured outputs for every step:
[demo/DEMO_TRANSCRIPT.md](demo/DEMO_TRANSCRIPT.md).

## 4. Anticipated questions and honest answers

**Q: Why is KPI-1 not passing? Is the project incomplete?**
A: KPI-1 is human-scored by design — two independent raters score the versioned rubric
(`docs/RUBRIC.md`). No rater has completed a sheet yet, so the contract engine reports
UNVERIFIABLE, exactly as the no-default-pass rule demands. The mechanical machinery
KPI-1 measures is complete and demonstrable; closing it needs ~30 minutes from two
raters who did not implement the system, using the evidence pointers in RUBRIC.md §5.1.
We never fabricated a score.

**Q: Why does a *clean* workload HOLD instead of ALLOW?**
A: Two reasons, both honest. First, the two manual requirements are UNVERIFIABLE and
hold the release by design. Second, three mandatory PASS findings (v5.0.0-13.1.1,
v5.0.0-15.3.1, v5.0.0-2.1.1) lack *evaluated independent oracle verdicts*, which the
gate requires before ALLOW — that's rule 14 in `verifier/policy.py`. The policy-layer
demo (`docs/demo/policy_allow_demo.py`) proves the gate does grant ALLOW/exit 0 for a
fully conforming finding set, and reverts to HOLD the moment one committed evidence
reference is removed. That demo is labeled constructed — no live path on this
codebase produces ALLOW today.

**Q: Is this the entire OWASP ASVS?**
A: No — a bounded experimental subset of 12 controls across L1/L2/L3, chosen to
exercise all six verification families (static AST, dynamic HTTP, configuration
drift, RBAC, dependency integrity, manual/hardware). Every document states this; the
automatable ratio (83.33%) is a property of this subset, not of ASVS.

**Q: Did you scan real third-party websites?**
A: The platform *can* verify arbitrary live web targets (identification, route
discovery, SSRF-guarded probes — exercised in the regression suite), but every
demonstrated run targets the bundled seeded-violation workload or RFC 2606 reserved
unresolvable names. Unauthorized scanning is out of scope; the SSRF egress guard
blocks loopback, RFC 1918 private ranges, and cloud metadata endpoints.

**Q: How do we know the evidence wasn't tampered with after the run?**
A: Records form SHA-256 hash chains closed by Ed25519-signed root anchors that commit
to the final sequence number and hash — defeating both tampering and truncation. The
out-of-band verifier (`docs/demo/verify_evidence_demo.py`) takes the public key
separately and re-verifies everything; a mutated record in a temporary copy is
rejected with a content-hash mismatch. The signing key is injected via environment,
never stored in the repo; the archive ships records and public anchors only.

**Q: The O2 baseline says 320 ms p95 and you report 13.285 ms — isn't that suspicious?**
A: The O2 numbers are the frozen baseline defined by the project brief
(`baselines/o2_reference.json`), not something we measured on this machine. The
contract compares our measured result against the frozen threshold (≤ 0.8 × O2 =
256 ms); 13.285 ms passes with ~20× margin. The honest caveat: that margin reflects
the modest declared load (30 requests, concurrency 3) inside the frozen envelope.

**Q: What is the difference between UNVERIFIABLE, ERROR, and HOLD?**
A: UNVERIFIABLE — the evidence is insufficient to decide (needs a human/HSM, or rater
sheets). ERROR — the measurement itself failed (target unreachable, DNS failure);
fail-closed. HOLD — decided but blocked pending adjudication (e.g. rater disagreement
beyond 10 points, or mandatory PASS findings lacking evaluated oracle verdicts).
Precedence: ERROR > FAIL > UNVERIFIABLE > HOLD > PASS.

**Q: Your pytest output shows a warning with a path from another machine. Is the
environment corrupted?**
A: The virtualenv's anyio bytecode cache embeds compile-time paths from the machine
where the environment was first built. Python validates cached bytecode against the
local source before executing it (verified by inspecting the cached code object while
imports resolve into the local venv), so execution is unaffected and the warning path
is cosmetic. All 160 tests pass.

**Q: What if the database or the vault dies mid-run?**
A: KPI-4: five deterministic faults — corrupted checkpoint, truncated journal line,
mid-run crash, evidence tamper, retried evidence write — all recovered (5/5) with
exactly-once semantics (no lost or duplicated findings). The recovery journal is a
write-ahead log; the vault is append-only.

**Q: Where are the production signing secrets and real user data?**
A: Nowhere in the deliverable. The signing key is supplied via
`CYBER64_SIGNING_KEY` at runtime (production refuses ephemeral keys); no private keys
are committed or archived. The only credentials shipped are documented demo-only
values. The excluded local database contained synthetic accounts only, and it is not
part of the archive.

**Q: How does this map to the SDGs in the brief?**
A: Only as an enabling contribution — SDG 16.6 (effective institutions) and SDG 9.5
(research/technology upgrade). No UN target achievement is claimed anywhere.

## 5. If the panel asks to see an artifact

| Ask | Open |
| :--- | :--- |
| The five-state contract in code | `verifier/policy.py`, `verifier/kpi_contract.py` |
| The vault and anchors | `verifier/evidence/vault.py`, `evidence/root_anchors.jsonl` |
| The seeded violations | `fixtures/seeded_violations.json` |
| The frozen baseline | `baselines/o2_reference.json` |
| The negative tests | `tests/test_negative_nt.py` |
| The live demo proof | `docs/demo/DEMO_TRANSCRIPT.md` + `docs/demo/logs/` |
| The honest failures | FINAL_REPORT.md §9.6 ("Where the system honestly does not pass") |
