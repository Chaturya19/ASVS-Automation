"""
CYBER-64: Production CI/CD Gating & Security Pipeline Runner
Software Modelling & DevOps Specialization

Executes automated ASVS v5.0.0 verification within continuous delivery pipelines:
  1. Loads target context & executes qualified adapters.
  2. Runs independent verification oracle.
  3. Commits tamper-evident Ed25519-signed evidence to the cryptographic vault.
  4. Evaluates fail-closed release policy gate.
  5. Strictly emits process exit codes:
       ALLOW -> 0
       BLOCK -> 1
       HOLD  -> 2
       ERROR -> 3
  Fulfills REG-01, REG-02, REG-03, REG-04, REG-05, AC-P.
"""

import sys
import uuid
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Optional

# Ensure project root in sys.path
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from verifier.contracts import (
    VerificationResult,
    VerificationStatus,
    TargetProfile
)
from verifier.adapters.registry import AdapterRegistry
from verifier.oracle import evaluate_independent_oracle
from verifier.evidence.vault import CryptographicEvidenceVault
from verifier.policy import evaluate_release_gate
from verifier.recovery.journal import EventJournal
from database.db import DatabaseManager
from database.models import TargetModel, VerificationRunModel



def export_report_from_data(data: Dict[str, Any], output_dir: Path, run_id: str):
    """Normalize an in-memory pipeline result and write JSON/HTML/PDF reports without a temp input file."""
    import json
    from reporting.report import normalize_result, render_html
    from reporting.pdf_report import render_pdf
    output_dir.mkdir(parents=True, exist_ok=True)
    report = normalize_result(data)
    json_path = output_dir / f"{run_id}.report.json"
    html_path = output_dir / f"{run_id}.report.html"
    pdf_path = output_dir / f"{run_id}.report.pdf"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    html_path.write_text(render_html(report), encoding="utf-8")
    pdf_path.write_bytes(render_pdf(report))
    return json_path, html_path, pdf_path


logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


class CIPipelineRunner:
    """Production CI/CD verification runner and deployment gate."""

    def __init__(
        self,
        target_dir: Optional[str] = None,
        db: Optional[DatabaseManager] = None,
        vault: Optional[CryptographicEvidenceVault] = None,
        journal: Optional[EventJournal] = None
    ):
        self.target_dir = target_dir
        self.db = db or DatabaseManager()
        self.vault = vault or CryptographicEvidenceVault()
        self.journal = journal or EventJournal()
        self.adapter_registry = AdapterRegistry()

    def execute_pipeline(self, commit_sha: Optional[str] = None, branch: str = "main", **kwargs) -> Dict[str, Any]:
        """Backward-compatible runner method for CI triggers and demo endpoints."""
        res = self.run_pipeline(
            target_id=kwargs.get("target_id", "CYBER-64-CORE"),
            target_version=commit_sha or "1.0.0",
            workspace_path=self.target_dir or str(REPO_ROOT),
            **kwargs
        )
        decision = res.get("decision", "HOLD")
        status_map = {
            "ALLOW": "DEPLOYED_TO_TARGET",
            "HOLD": "HELD_FOR_REVIEW",
            "BLOCK": "BLOCKED",
            "ERROR": "BLOCKED"
        }
        counts = res.get("counts", {
            "total": res.get("findings_count", 0),
            "PASS": 0,
            "FAIL": 0,
            "UNVERIFIABLE": 0,
            "ERROR": 0
        })
        return {
            **res,
            "pipeline_id": f"PIPE-{uuid.uuid4().hex[:8]}",
            "commit": commit_sha or "main",
            "branch": branch,
            "gate_decision": decision,
            "deployment_status": status_map.get(decision, "BLOCKED"),
            "counts": counts,
            "evidence_id": res.get("evidence_id", f"EVID-PIPELINE-{commit_sha or 'main'}")
        }



    def run_pipeline(
        self,
        target_id: str = "CYBER-64-CORE",
        target_version: str = "1.0.0",
        workspace_path: Optional[str] = None,
        target_url: Optional[str] = None,
        profile_name: str = "level-1",
        asvs_requirements: Optional[List[str]] = None,
        idempotency_key: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Executes full ASVS verification pipeline against target.
        Returns pipeline summary and process exit code.
        """
        run_id = f"RUN-{uuid.uuid4().hex[:8]}"
        idemp_key = idempotency_key or f"IDEMP-{run_id}"
        stage_log: List[Dict[str, str]] = []

        def _log(step: str, status: str, details: str) -> None:
            stage_log.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "step": step,
                "status": status,
                "details": details,
            })

        _log("Pipeline Initialised", "INFO", f"run_id={run_id} target={target_id} profile={profile_name}")

        # 1. Check idempotency
        existing_run = self.db.get_run_by_idempotency_key(idemp_key)
        if existing_run and existing_run.get("status") == "COMPLETED":
            logging.info(f"Returning cached idempotent run {existing_run['run_id']}")
            _log("Idempotency Check", "INFO", f"Replaying cached run {existing_run['run_id']}")
            return {
                "run_id": existing_run["run_id"],
                "decision": existing_run["decision"],
                "exit_code": existing_run["exit_code"],
                "rationale": existing_run["rationale"],
                "is_cached": True,
                "log": stage_log,
            }

        # 2. Register Target & Initialize Run
        target_model = TargetModel(
            target_id=target_id,
            name=f"Service {target_id}",
            target_type="service",
            base_url=target_url,
            workspace_path=workspace_path or str(REPO_ROOT)
        )
        self.db.register_target(target_model)
        _log("Target Registration", "SUCCESS", f"Target {target_id} registered")

        run_model = VerificationRunModel(
            run_id=run_id,
            target_id=target_id,
            target_version=target_version,
            profile=profile_name,
            idempotency_key=idemp_key,
            status="IN_PROGRESS"
        )
        self.db.create_verification_run(run_model)
        self.journal.append_event(run_id, "RUN_STARTED", {"target_id": target_id, "profile": profile_name})

        # 3. Determine requirements to verify
        req_list = asvs_requirements or [
            "v5.0.0-15.2.1",  # Dependency SCA
            "v5.0.0-2.1.1",   # AST Dangerous Sinks
            "v5.0.0-15.3.1",  # Secret Scanner
            "v5.0.0-13.1.1",  # Debug flags
        ]
        if target_url:
            req_list.extend(["v5.0.0-13.2.1", "v5.0.0-4.1.1"])

        target_context = {
            "target_id": target_id,
            "target_version": target_version,
            "workspace_path": workspace_path or str(REPO_ROOT),
            "target_url": target_url,
            "allow_local": False
        }

        # 4. Execute Verification Adapters
        results: List[VerificationResult] = []
        execution_errors: List[str] = []
        scan_status = "SUCCESS"

        for asvs_id in req_list:
            try:
                self.journal.append_event(run_id, "REQUIREMENT_STARTED", {"asvs_id": asvs_id})
                result = self.adapter_registry.verify_requirement(asvs_id, target_context, run_id)
                results.append(result)
                status_label = result.status.value if hasattr(result.status, "value") else str(result.status)
                log_status = {"PASS": "SUCCESS", "UNVERIFIABLE": "HOLD"}.get(
                    status_label, "FAILURE" if status_label in ("FAIL", "ERROR") else "INFO"
                )
                _log(f"Requirement {asvs_id}", log_status, f"adapter={result.adapter_name} result={status_label}")
                self.journal.append_event(
                    run_id,
                    "REQUIREMENT_COMPLETED",
                    {"asvs_id": asvs_id, "status": result.status.value, "adapter": result.adapter_name}
                )
            except Exception as exc:
                logging.error(f"Scanner exception executing {asvs_id}: {str(exc)}")
                execution_errors.append(f"Adapter error on {asvs_id}: {str(exc)}")
                scan_status = "FAILED"

        _log(
            "Adapter Execution",
            "SUCCESS" if scan_status == "SUCCESS" else "FAILURE",
            f"{len(results)} requirement adapters executed, {len(execution_errors)} error(s)",
        )

        # 5. Execute Independent Oracle
        oracle_verdicts = []
        for res in results:
            v = evaluate_independent_oracle(res.asvs_id, res, target_context)
            oracle_verdicts.append(v)
            self.journal.append_event(
                run_id,
                "ORACLE_EVALUATED",
                {"asvs_id": res.asvs_id, "is_mismatch": v.is_mismatch}
            )

        mismatch_count = sum(1 for v in oracle_verdicts if v.is_mismatch)
        _log(
            "Independent Oracle",
            "SUCCESS" if not mismatch_count else "FAILURE",
            f"{len(oracle_verdicts)} verdicts evaluated, {mismatch_count} mismatch(es)",
        )

        # 6. Commit Cryptographic Evidence Vault Records
        committed_records = []
        prev_hash = self.vault.GENESIS_HASH

        for seq, res in enumerate(results, start=1):
            signed_rec, _ = self.vault.commit_verification_result(res, seq, prev_hash)
            # Bind the finding to the exact committed evidence record before policy evaluation/reporting.
            res.raw_evidence_ref = signed_rec.evidence_id
            self.db.save_finding(res, evidence_id=signed_rec.evidence_id)
            self.db.save_evidence_record(signed_rec)
            committed_records.append(signed_rec)
            prev_hash = signed_rec.content_hash

        # Create Root Anchor
        root_anchor = None
        anchor_valid = True
        evidence_valid = True

        if committed_records:
            root_anchor = self.vault.create_root_anchor(run_id, committed_records[-1])
            is_valid, _ = self.vault.verify_ledger_against_root_anchor(committed_records, root_anchor)
            evidence_valid = is_valid
            anchor_valid = is_valid

        _log(
            "Evidence Vault",
            "SUCCESS" if evidence_valid else "FAILURE",
            f"{len(committed_records)} signed record(s) committed; root anchor {'valid' if anchor_valid else 'INVALID'}",
        )

        # 7. Evaluate Policy Release Gate
        target_profile = TargetProfile(
            profile_name=profile_name,
            target_id=target_id,
            target_version=target_version,
            mandatory_requirements=req_list
        )

        decision_str, rationale, exit_code = evaluate_release_gate(
            target_profile=target_profile,
            findings=results,
            oracle_verdicts=oracle_verdicts,
            evidence_valid=evidence_valid,
            anchor_valid=anchor_valid,
            scan_status=scan_status,
            execution_errors=execution_errors
        )

        _log(
            "Release Gate",
            {"ALLOW": "SUCCESS", "HOLD": "HOLD"}.get(decision_str, "FAILURE"),
            f"{decision_str} (exit {exit_code}): {rationale}",
        )

        # 8. Record Final Run Status in Database & Journal
        final_status = "COMPLETED" if scan_status == "SUCCESS" else "FAILED"
        self.db.update_verification_run(
            run_id=run_id,
            status=final_status,
            decision=decision_str,
            exit_code=exit_code,
            rationale=rationale
        )
        self.journal.append_event(
            run_id,
            "RUN_COMPLETED",
            {"decision": decision_str, "exit_code": exit_code, "findings_count": len(results)}
        )

        logging.info(f"CI Gate Evaluation: {decision_str} (Exit Code: {exit_code}) - {rationale}")

        pass_count = sum(1 for r in results if r.status == VerificationStatus.PASS)
        fail_count = sum(1 for r in results if r.status == VerificationStatus.FAIL)
        unverif_count = sum(1 for r in results if r.status == VerificationStatus.UNVERIFIABLE)
        error_count = sum(1 for r in results if r.status == VerificationStatus.ERROR)

        evidence_id = committed_records[0].evidence_id if committed_records else f"EVID-{run_id}-0001"

        # Export machine-readable and human-readable reports for every completed run.
        # The report labels signatures as verified only when a verifier result exists.
        report_input = {
            "run_id": run_id,
            "target_id": target_id,
            "target_version": target_version,
            "asvs_version": "5.0.0",
            "gate_decision": decision_str,
            "rationale": rationale,
            "evidence_id": evidence_id,
            "anchor_valid": anchor_valid,
            "findings": [r.model_dump(mode="json") for r in results],
        }
        reports_dir = REPO_ROOT / "reports"
        report_json_path, report_html_path, report_pdf_path = export_report_from_data(report_input, reports_dir, run_id)
        _log("Report Export", "SUCCESS", f"JSON + HTML + PDF reports written to {reports_dir}")

        return {
            "run_id": run_id,
            "target_id": target_id,
            "target_version": target_version,
            "decision": decision_str,
            "exit_code": exit_code,
            "rationale": rationale,
            "findings_count": len(results),
            "counts": {
                "total": len(results),
                "PASS": pass_count,
                "FAIL": fail_count,
                "UNVERIFIABLE": unverif_count,
                "ERROR": error_count
            },
            "evidence_id": evidence_id,
            "root_anchor": root_anchor,
            "report_json": str(report_json_path),
            "report_html": str(report_html_path),
            "report_pdf": str(report_pdf_path),
            "log": stage_log,
        }



def main():
    runner = CIPipelineRunner()
    result = runner.run_pipeline()
    sys.exit(result["exit_code"])


if __name__ == "__main__":
    main()
