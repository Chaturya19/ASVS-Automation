"""Report normalization and safe HTML rendering for CYBER-64 run results.

This module deliberately does not upgrade weak evidence into strong claims: a
hash is reported as a digest, and signature verification is reported only when
signature metadata is present and a verifier has actually confirmed it.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

STATUSES = {"PASS", "FAIL", "UNVERIFIABLE", "ERROR", "HOLD", "NOT_APPLICABLE"}
CANONICAL_ASVS = re.compile(r"^v5\.0\.0-\d+\.\d+\.\d+$")


def canonical_json_bytes(value: Any) -> bytes:
    """Stable UTF-8 JSON serialization for report digests (not a JCS claim)."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _first(data: Mapping[str, Any], *keys: str, default: Any = None) -> Any:
    for key in keys:
        if data.get(key) is not None:
            return data[key]
    return default


def normalize_result(source: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize both pipeline-style summaries and finding/evidence JSON exports."""
    metadata = source.get("metadata", {})
    if isinstance(metadata, Mapping):
        source = {**metadata, **source}
    raw_findings = _first(source, "findings", "results", "requirements", default=[])
    if not isinstance(raw_findings, list):
        raw_findings = []
    findings: list[dict[str, Any]] = []
    for index, raw in enumerate(raw_findings, 1):
        if not isinstance(raw, Mapping):
            continue
        status = str(_first(raw, "status", "result", default="UNVERIFIABLE")).upper()
        if status not in STATUSES:
            status = "ERROR"
        asvs_id = str(_first(raw, "asvs_id", "canonical_id", "requirement_id", "requirement", default="UNKNOWN"))
        internal_id = _first(raw, "internal_control_id", "control_id")
        canonical = asvs_id if CANONICAL_ASVS.fullmatch(asvs_id) else None
        evidence = _first(raw, "evidence_data", "evidence", "evidence_data_json", default={})
        if not isinstance(evidence, (dict, list, str, int, float, bool)) and evidence is not None:
            evidence = str(evidence)
        finding = {
            "finding_id": str(_first(raw, "finding_id", "verification_id", "id", default=f"FINDING-{index:04d}")),
            "asvs_id": canonical,
            "reported_requirement_id": asvs_id,
            "internal_control_id": internal_id,
            "test_id": _first(raw, "test_id", "verification_method"),
            "title": _first(raw, "title", "name", default=asvs_id),
            "status": status,
            "severity": str(_first(raw, "severity", default="MEDIUM")).upper(),
            "reason": str(_first(raw, "reason", "rationale", "description", default="No explanation supplied.")),
            "expected": _first(raw, "expected", "expected_behavior", "expected_result"),
            "observed": _first(raw, "observed", "observed_behavior", "observed_result"),
            "evidence": evidence,
            "timestamp": _first(raw, "timestamp", "observed_at"),
            "adapter_name": _first(raw, "adapter_name", "tool", "scanner"),
            "adapter_version": _first(raw, "adapter_version", "tool_version"),
            "adapter_state": _first(raw, "adapter_state"),
            "applicability": _first(raw, "applicability", default="APPLICABLE"),
            "evidence_hash": _first(raw, "content_hash", "evidence_hash", "sha256_hash"),
            "signature_present": bool(_first(raw, "signature", "signature_value", default="")),
            "signature_verified": _first(raw, "signature_verified", default=None),
        }
        if canonical is None:
            finding["mapping_warning"] = "Reported ID is not a canonical v5.0.0 ASVS ID; verify mapping before treating this as ASVS coverage."
        if status == "PASS" and finding["expected"] is not None and finding["observed"] is not None and finding["expected"] != finding["observed"]:
            finding["consistency_warning"] = "Expected and observed values differ; a PASS requires a requirement-specific assertion, not just a rejection status."
        if status in {"PASS", "FAIL"} and not evidence:
            finding["evidence_warning"] = "No evidence payload supplied; finding is not independently auditable from this export alone."
        findings.append(finding)

    counts = Counter(f["status"] for f in findings)
    for status in ("PASS", "FAIL", "UNVERIFIABLE", "ERROR", "HOLD", "NOT_APPLICABLE"):
        counts.setdefault(status, 0)
    decision = str(_first(source, "gate_decision", "decision", default="HOLD")).upper()
    if decision not in {"ALLOW", "HOLD", "BLOCK", "ERROR"}:
        decision = "ERROR"
    signature_claim = bool(_first(source, "signature_verified", default=False))
    integrity = {
        "report_digest_algorithm": "SHA-256",
        "report_digest_scope": "normalized report payload before integrity.sha256 is added",
        "signature_present": any(f["signature_present"] for f in findings),
        "signature_verified": signature_claim,
        "trust_anchor_verified": bool(_first(source, "trust_anchor_verified", "anchor_valid", default=False)),
        "note": "A SHA-256 digest detects changes only when compared with a trusted digest. It does not authenticate the producer or prevent rollback by itself.",
    }
    normalized = {
        "report_schema_version": "1.0.0",
        "product": "CYBER-64",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "run_id": _first(source, "run_id", "id", default="UNKNOWN-RUN"),
        "evidence_id": _first(source, "evidence_id"),
        "target": {
            "id": _first(source, "target_id", "app_id", default="UNKNOWN-TARGET"),
            "version": _first(source, "target_version", "app_version", default="UNKNOWN"),
            "url": _first(source, "target_url", "url"),
            "final_url": _first(source, "target_final_url", "final_url"),
            "scope": _first(source, "target_scope", "scope"),
        },
        "asvs_version": _first(source, "asvs_version", default="5.0.0"),
        "gate_decision": decision,
        "rationale": str(_first(source, "rationale", "decision_rationale", default="No gate rationale supplied.")),
        "counts": dict(counts),
        "total_findings": len(findings),
        "findings": findings,
        "integrity": integrity,
    }
    digest_payload = dict(normalized)
    normalized["integrity"]["sha256"] = hashlib.sha256(canonical_json_bytes(digest_payload)).hexdigest()
    return normalized


def render_html(report: Mapping[str, Any]) -> str:
    def esc(value) -> str:
        if value is None:
            text = ""
        elif isinstance(value, (dict, list)):
            text = json.dumps(value, ensure_ascii=False)
        else:
            text = str(value)
        return html.escape(text)

    counts = report.get("counts", {})
    chips = "".join(f'<div class="metric"><b>{esc(counts.get(s, 0))}</b><span>{esc(s)}</span></div>' for s in ("PASS", "FAIL", "UNVERIFIABLE", "ERROR", "HOLD"))
    rows = []
    for f in report.get("findings", []):
        warnings = " ".join(str(f[k]) for k in ("mapping_warning", "consistency_warning", "evidence_warning") if f.get(k))
        rows.append("<tr>" + "".join([
            f'<td>{esc(f.get("asvs_id") or f.get("reported_requirement_id"))}</td>',
            f'<td>{esc(f.get("internal_control_id"))}</td>',
            f'<td><span class="status {esc(f.get("status"))}">{esc(f.get("status"))}</span></td>',
            f'<td>{esc(f.get("severity"))}</td>',
            f'<td><b>{esc(f.get("title"))}</b><br>{esc(f.get("reason"))}' + (f'<p class="warning">{esc(warnings)}</p>' if warnings else "") + '</td>',
            f'<td><details><summary>Inspect evidence</summary><pre>{esc(f.get("evidence"))}</pre><p>Expected: {esc(f.get("expected"))}</p><p>Observed: {esc(f.get("observed"))}</p><p>Adapter: {esc(f.get("adapter_name"))} {esc(f.get("adapter_version"))}</p><p>Hash: {esc(f.get("evidence_hash"))}</p><p>Signature present: {esc(f.get("signature_present"))}; verified: {esc(f.get("signature_verified"))}</p></details></td>'
        ]) + "</tr>")
    integrity = report.get("integrity", {})
    _target_block = report.get("target", dict())
    _target_url_html = (
        f' &middot; Tested Application: <b>{esc(_target_block.get("url"))}</b>'
        if _target_block.get("url") else ""
    )
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CYBER-64 Verification Report</title>
<style>
:root{{color-scheme:light dark;font-family:system-ui,Segoe UI,sans-serif}}body{{margin:0;padding:2rem;max-width:1400px;margin-inline:auto}}header{{display:flex;justify-content:space-between;gap:1rem;align-items:center;flex-wrap:wrap}}.decision{{font-size:1.15rem;font-weight:800;padding:.55rem .9rem;border:1px solid currentColor;border-radius:.5rem}}.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:.7rem;margin:1.5rem 0}}.metric{{padding:1rem;border:1px solid #8887;border-radius:.6rem;display:grid;gap:.2rem}}.metric b{{font-size:1.6rem}}.metric span{{font-size:.85rem}}.table-wrap{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;min-width:950px}}th,td{{padding:.8rem;text-align:left;vertical-align:top;border-bottom:1px solid #8886}}th{{position:sticky;top:0;background:Canvas}}.status{{font-weight:800}}.FAIL,.warning{{color:#d94841}}.UNVERIFIABLE,.ERROR,.HOLD{{color:#b7791f}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;max-width:450px}}details{{min-width:180px}}.notice{{border:1px solid #8887;padding:1rem;border-radius:.5rem;margin:1rem 0}}small{{overflow-wrap:anywhere}}@media(max-width:650px){{body{{padding:1rem}}}}
</style></head><body><header><div><h1>CYBER-64 Verification Report</h1><p>Run: <b>{esc(report.get("run_id"))}</b> · Target: {esc(report.get("target", dict()).get("id"))}{_target_url_html} · ASVS: {esc(report.get("asvs_version"))}</p></div><div class="decision">{esc(report.get("gate_decision"))}</div></header>
<p>{esc(report.get("rationale"))}</p><section class="metrics">{chips}</section>
<div class="notice"><b>Evidence integrity</b><p>SHA-256: <small>{esc(integrity.get("sha256"))}</small></p><p>Signature present: {esc(integrity.get("signature_present"))} · Signature verified: {esc(integrity.get("signature_verified"))} · Trust anchor verified: {esc(integrity.get("trust_anchor_verified"))}</p><p>{esc(integrity.get("note"))}</p></div>
<div class="table-wrap"><table><thead><tr><th>ASVS ID</th><th>Internal ID</th><th>Result</th><th>Severity</th><th>Finding</th><th>Evidence</th></tr></thead><tbody>{''.join(rows) or '<tr><td colspan="6">No findings supplied.</td></tr>'}</tbody></table></div>
<footer><p><small>Generated {esc(report.get("generated_at"))}. This report is a software verification output, not an OWASP certification or a substitute for manual review. Only requirements explicitly mapped to verified canonical IDs should be counted as ASVS coverage.</small></p></footer></body></html>'''


def export_report(input_path: str | Path, output_dir: str | Path) -> tuple[Path, Path]:
    input_path, output_dir = Path(input_path), Path(output_dir)
    source = json.loads(input_path.read_text(encoding="utf-8"))
    if not isinstance(source, dict):
        raise ValueError("Input JSON must contain an object at its root.")
    report = normalize_result(source)
    output_dir.mkdir(parents=True, exist_ok=True)
    stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(report.get("run_id", "report")))
    json_path = output_dir / f"{stem}.report.json"
    html_path = output_dir / f"{stem}.report.html"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    html_path.write_text(render_html(report), encoding="utf-8")
    return json_path, html_path
