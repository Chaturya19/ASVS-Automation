"""
Grader-facing evidence index generator.

Scans the repository's evidence-bearing artifacts (acceptance campaigns, SIEM
exports, the hash-chained evidence vault, recovery journal, rubric score
sheets, and frozen configuration) and regenerates docs/EVIDENCE_INDEX.md.

Usage:
    python scripts/generate_evidence_index.py
    python scripts/generate_evidence_index.py --output docs/EVIDENCE_INDEX.md
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

FROZEN_INPUTS = {
    "requirements": REPO_ROOT / "requirements" / "requirements.json",
    "o2_baseline": REPO_ROOT / "baselines" / "o2_reference.json",
    "load_profile": REPO_ROOT / "baselines" / "load_profile.json",
    "rubric": REPO_ROOT / "rubric" / "automation_rubric.json",
    "seeded_violations": REPO_ROOT / "fixtures" / "seeded_violations.json",
}


def _sha256(path: Path) -> str:
    import hashlib
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _campaign_rows(acceptance_dir: Path) -> list:
    rows = []
    if not acceptance_dir.is_dir():
        return rows
    for campaign_dir in sorted(acceptance_dir.iterdir()):
        manifest_path = campaign_dir / "manifest.json"
        if not campaign_dir.is_dir() or not manifest_path.is_file():
            continue
        manifest = _read_json(manifest_path) or {}
        contract = manifest.get("contract", {})
        verdict_summary = ", ".join(
            f"{v.get('kpi_id')}:{v.get('status')}" for v in contract.get("verdicts", [])
        )
        rows.append({
            "campaign_id": manifest.get("campaign_id", campaign_dir.name),
            "generated_at": manifest.get("generated_at", ""),
            "overall_status": contract.get("overall_status", "UNKNOWN"),
            "mechanical": contract.get("overall_status_mechanical", ""),
            "verdicts": verdict_summary,
            "artifacts": [
                str((campaign_dir / name).relative_to(REPO_ROOT)).replace("\\", "/")
                for name in ("manifest.json", "evidence_package.json", "traces.jsonl")
                if (campaign_dir / name).is_file()
            ],
        })
    return rows


def _siem_rows(exports_dir: Path) -> list:
    rows = []
    if not exports_dir.is_dir():
        return rows
    for path in sorted(exports_dir.glob("SIEM-*.json")):
        package = _read_json(path) or {}
        rows.append({
            "export_id": package.get("export_id", path.stem),
            "generated_at": package.get("generated_at", ""),
            "package_sha256": package.get("package_sha256", ""),
            "counts": package.get("counts", {}),
            "artifact": str(path.relative_to(REPO_ROOT)).replace("\\", "/"),
        })
    return rows


def _vault_summary(vault_dir: Path) -> dict:
    index_path = vault_dir / "evidence_index.json"
    summary = {"index_present": index_path.is_file(), "records": 0, "integrity_failures": None, "root_anchors": 0}
    if index_path.is_file():
        index = _read_json(index_path) or {}
        summary["records"] = len(index.get("records", []))
    anchors_path = vault_dir / "root_anchors.jsonl"
    if anchors_path.is_file():
        summary["root_anchors"] = sum(1 for line in anchors_path.read_text(encoding="utf-8").splitlines() if line.strip())
    try:
        from verifier.core.evidence import EvidenceVault
        index = _read_json(index_path) or {}
        records = index.get("records", [])
        if records:
            vault = EvidenceVault(evidence_dir=str(vault_dir))
            summary["integrity_failures"] = sum(
                1 for rec in records if not vault.verify_integrity(rec.get("evidence_id", ""))
            )
    except Exception:
        summary["integrity_failures"] = None
    return summary


def _score_sheet_rows(sheets_dir: Path) -> list:
    rows = []
    if not sheets_dir.is_dir():
        return rows
    for path in sorted(sheets_dir.glob("*.json")):
        sheet = _read_json(path) or {}
        rows.append({
            "sheet": path.name,
            "rater_id": sheet.get("rater_id", path.stem),
            "completed": bool(sheet.get("completed", False)),
        })
    return rows


def _journal_summary(journal_path: Path) -> dict:
    if not journal_path.is_file():
        return {"present": False, "events": 0, "size_bytes": 0}
    text = journal_path.read_text(encoding="utf-8", errors="replace")
    return {
        "present": True,
        "events": sum(1 for line in text.splitlines() if line.strip()),
        "size_bytes": journal_path.stat().st_size,
    }


def generate(output_path: Path) -> str:
    acceptance_rows = _campaign_rows(REPO_ROOT / "acceptance")
    siem_rows = _siem_rows(REPO_ROOT / "siem" / "exports")
    vault = _vault_summary(REPO_ROOT / "evidence")
    sheets = _score_sheet_rows(REPO_ROOT / "rubric" / "score_sheets")
    journal = _journal_summary(REPO_ROOT / "recovery" / "journal.log")

    lines = [
        "# Evidence Index (generated)",
        "",
        f"Generated: {datetime.now(timezone.utc).isoformat()} by `scripts/generate_evidence_index.py`.",
        "",
        "Every row below points at a machine-produced artifact; nothing in this index is hand-written.",
        "",
        "## 1. Acceptance campaigns (`acceptance/<campaign_id>/`)",
        "",
    ]
    if acceptance_rows:
        lines += [
            "| Campaign | Overall | Mechanical (KPI-2..6) | Verdicts | Artifacts |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
        for row in acceptance_rows:
            artifacts = "<br>".join(f"`{a}`" for a in row["artifacts"])
            lines.append(
                f"| `{row['campaign_id']}` | **{row['overall_status']}** | {row['mechanical']} | {row['verdicts']} | {artifacts} |"
            )
    else:
        lines.append("_No campaigns found. Run `python scripts/run_acceptance_campaign.py`._")

    lines += ["", "## 2. SIEM retention exports (`siem/exports/`)", ""]
    if siem_rows:
        lines += [
            "| Export | Generated | Counts | Artifact |",
            "| :--- | :--- | :--- | :--- |",
        ]
        for row in siem_rows:
            counts = ", ".join(f"{k}={v}" for k, v in sorted(row["counts"].items()))
            lines.append(f"| `{row['export_id']}` | {row['generated_at']} | {counts} | `{row['artifact']}` |")
    else:
        lines.append("_No SIEM exports yet. Use `POST /api/siem/export` on the running platform._")

    lines += [
        "",
        "## 3. Evidence vault (`evidence/`)",
        "",
        f"- Index present: **{vault['index_present']}** - records: **{vault['records']}**",
        f"- Signed root anchors: **{vault['root_anchors']}**",
        "- Integrity verification failures: "
        + (f"**{vault['integrity_failures']}**" if vault["integrity_failures"] is not None else "_not evaluated_"),
        "",
        "## 4. Recovery journal (`recovery/journal.log`)",
        "",
        f"- Present: **{journal['present']}** - events: **{journal['events']}** ({journal['size_bytes']} bytes)",
        "",
        "## 5. Rubric score sheets (`rubric/score_sheets/`)",
        "",
    ]
    if sheets:
        lines += ["| Sheet | Rater | Completed |", "| :--- | :--- | :--- |"]
        for row in sheets:
            lines.append(f"| `{row['sheet']}` | {row['rater_id']} | {'YES' if row['completed'] else 'no (template)'} |")
    else:
        lines.append("_No score sheets found._")

    lines += ["", "## 6. Frozen inputs (SHA-256 fingerprints)", ""]
    lines += ["| Input | Path | SHA-256 |", "| :--- | :--- | :--- |"]
    for name, path in FROZEN_INPUTS.items():
        if path.is_file():
            lines.append(f"| {name} | `{path.relative_to(REPO_ROOT).as_posix()}` | `{_sha256(path)}` |")
        else:
            lines.append(f"| {name} | `{path.relative_to(REPO_ROOT).as_posix()}` | _missing_ |")

    lines += [
        "",
        "## 7. Reproduction commands",
        "",
        "```powershell",
        "./.venv/Scripts/python.exe scripts/run_acceptance_campaign.py   # AC-1..4 campaign + evidence package",
        "./.venv/Scripts/python.exe scripts/validate_k8s.py             # cluster-ready manifest validation",
        "./.venv/Scripts/python.exe -m pytest -q                        # full regression suite",
        "```",
        "",
    ]

    rendered = "\n".join(lines)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(rendered, encoding="utf-8")
    return rendered


def main() -> int:
    parser = argparse.ArgumentParser(description="Regenerate the grader-facing evidence index")
    parser.add_argument("--output", default=str(REPO_ROOT / "docs" / "EVIDENCE_INDEX.md"))
    args = parser.parse_args()
    rendered = generate(Path(args.output))
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
