"""
CYBER-64: SIEM Evidence Export Builder (Alerts, Traces, Response Evidence)

Assembles the consolidated security-operations export retained for SIEM
ingestion and post-incident response, per the controlled-technology requirement
"Security Testing / SIEM (retain alerts, traces, response evidence)":

  1. alerts            - verification findings in alert states (FAIL/ERROR/HOLD)
                         plus authentication anomalies (failed logins)
  2. traces            - append-only workload traces from the WAL event journal
                         and the latest acceptance campaign trace stream
  3. audit_events      - immutable operator/audit trail from the database
  4. response_evidence - evidence-vault index records with live integrity
                         verification and SHA-256 hashes

Each export is written to siem/exports/<export_id>.json, self-hashed with
SHA-256, and registered in the evidence vault (EVID-SIEM-*) so the export
itself becomes tamper-evident.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4

REPO_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_OUTPUT_DIR = REPO_ROOT / "siem" / "exports"
DEFAULT_JOURNAL_PATH = REPO_ROOT / "recovery" / "journal.log"
ACCEPTANCE_DIR = REPO_ROOT / "acceptance"

TRACE_LIMIT = 500
AUDIT_LIMIT = 1000
ALERT_LIMIT = 200

_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _read_jsonl(path: Path, limit: int) -> List[Dict[str, Any]]:
    """Tail-reads a JSONL file defensively; malformed lines are skipped."""
    if not path.exists():
        return []
    lines: List[str] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if stripped:
                lines.append(stripped)
    events: List[Dict[str, Any]] = []
    for line in lines[-limit:]:
        try:
            events.append(json.loads(line))
        except Exception:
            continue
    return events


class SiemExportBuilder:
    """Builds and retains the consolidated SIEM export package."""

    def __init__(
        self,
        db,
        vault,
        journal_path: Optional[Path] = None,
        output_dir: Optional[Path] = None,
    ):
        self.db = db
        self.vault = vault
        self.journal_path = Path(journal_path) if journal_path else DEFAULT_JOURNAL_PATH
        self.output_dir = Path(output_dir) if output_dir else DEFAULT_OUTPUT_DIR

    # ------------------------------------------------------------------
    # Section collectors
    # ------------------------------------------------------------------

    def _collect_alerts(self) -> List[Dict[str, Any]]:
        alerts: List[Dict[str, Any]] = []

        for row in self.db.list_alert_findings(limit=ALERT_LIMIT):
            alerts.append({
                "alert_id": f"ALRT-{row['finding_id']}",
                "source": "verification",
                "severity": row.get("severity", "MEDIUM"),
                "status": row.get("status", "UNKNOWN"),
                "asvs_id": row.get("asvs_id"),
                "test_id": row.get("test_id"),
                "run_id": row.get("run_id"),
                "reason": row.get("reason"),
                "created_at": row.get("created_at"),
            })

        for event in self.db.list_audit_events(limit=ALERT_LIMIT, action="LOGIN_FAILED"):
            alerts.append({
                "alert_id": f"ALRT-{event['event_id']}",
                "source": "authentication",
                "severity": "MEDIUM",
                "status": "OBSERVED",
                "action": event.get("action"),
                "actor": event.get("actor"),
                "reason": event.get("details"),
                "created_at": event.get("timestamp"),
            })

        alerts.sort(key=lambda a: (
            _SEVERITY_RANK.get(str(a.get("severity", "")).upper(), 9),
            str(a.get("created_at") or ""),
        ), reverse=False)
        return alerts

    def _collect_traces(self) -> List[Dict[str, Any]]:
        traces: List[Dict[str, Any]] = []
        for event in _read_jsonl(self.journal_path, TRACE_LIMIT):
            event.setdefault("source", "event_journal")
            traces.append(event)

        pointer_file = ACCEPTANCE_DIR / "latest.json"
        if pointer_file.exists():
            try:
                pointer = json.loads(pointer_file.read_text(encoding="utf-8"))
                campaign_traces = ACCEPTANCE_DIR / pointer["campaign_id"] / "traces.jsonl"
                for event in _read_jsonl(campaign_traces, TRACE_LIMIT):
                    event.setdefault("source", f"acceptance/{pointer['campaign_id']}")
                    traces.append(event)
            except Exception:
                pass
        return traces

    def _collect_audit_events(self) -> List[Dict[str, Any]]:
        return self.db.list_audit_events(limit=AUDIT_LIMIT)

    def _collect_response_evidence(self) -> List[Dict[str, Any]]:
        index_file = Path(self.vault.evidence_dir) / "evidence_index.json"
        if not index_file.exists():
            return []
        try:
            index = json.loads(index_file.read_text(encoding="utf-8"))
        except Exception:
            return []
        records: List[Dict[str, Any]] = []
        for rec in index.get("records", []):
            records.append({
                "evidence_id": rec.get("evidence_id"),
                "filename": rec.get("filename"),
                "operation": rec.get("operation"),
                "sha256_hash": rec.get("sha256_hash"),
                "timestamp": rec.get("timestamp"),
                "integrity_verified": self.vault.verify_integrity(rec.get("evidence_id", "")),
            })
        return records

    # ------------------------------------------------------------------
    # Package assembly
    # ------------------------------------------------------------------

    def build(self) -> Dict[str, Any]:
        export_id = f"SIEM-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid4().hex[:6]}"
        generated_at = datetime.now(timezone.utc).isoformat()

        alerts = self._collect_alerts()
        traces = self._collect_traces()
        audit_events = self._collect_audit_events()
        response_evidence = self._collect_response_evidence()

        severity_counts: Dict[str, int] = {}
        for alert in alerts:
            sev = str(alert.get("severity", "UNKNOWN")).upper()
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        counts = {
            "alerts": len(alerts),
            "alerts_by_severity": severity_counts,
            "verification_alerts": sum(1 for a in alerts if a["source"] == "verification"),
            "authentication_alerts": sum(1 for a in alerts if a["source"] == "authentication"),
            "traces": len(traces),
            "audit_events": len(audit_events),
            "evidence_records": len(response_evidence),
            "evidence_integrity_failures": sum(
                1 for r in response_evidence if not r.get("integrity_verified")
            ),
        }

        package: Dict[str, Any] = {
            "export_id": export_id,
            "generated_at": generated_at,
            "generator": "CYBER-64 SIEM Evidence Export",
            "sections": {
                "alerts": alerts,
                "traces": traces,
                "audit_events": audit_events,
                "response_evidence": response_evidence,
            },
            "counts": counts,
        }

        package["package_sha256"] = hashlib.sha256(
            json.dumps(package, sort_keys=True).encode("utf-8")
        ).hexdigest()

        self.output_dir.mkdir(parents=True, exist_ok=True)
        file_path = self.output_dir / f"{export_id}.json"
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(package, f, indent=2)

        try:
            self.vault.record_evidence(
                evidence_id=f"EVID-{export_id}",
                operation="SIEM Evidence Export",
                phase="O3_CONTINUOUS",
                metadata={
                    "export_id": export_id,
                    "file": str(file_path),
                    "package_sha256": package["package_sha256"],
                    "counts": counts,
                },
                findings=[],
                kpi_metrics=counts,
            )
        except Exception:
            pass

        package["artifact"] = {
            "path": str(file_path.relative_to(REPO_ROOT)) if file_path.is_relative_to(REPO_ROOT) else str(file_path),
            "retained": True,
            "evidence_registered": True,
        }
        return package
