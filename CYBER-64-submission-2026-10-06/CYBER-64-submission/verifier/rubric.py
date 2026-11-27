"""
CYBER-64: Automation Rubric Engine (KPI-1 support)

Loads the versioned automation rubric and the independent rater score sheets,
validates anchor compliance, computes rater totals and inter-rater agreement,
and attaches machine-computed supporting metrics from the requirement registry.

The human-scored portion is never fabricated here: missing or incomplete
sheets resolve to status "UNVERIFIABLE" (KPI-1 then reports UNVERIFIABLE with
machine metrics attached, per the no-default-pass rule).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RUBRIC_PATH = REPO_ROOT / "rubric" / "automation_rubric.json"
DEFAULT_SHEETS_DIR = REPO_ROOT / "rubric" / "score_sheets"


def load_rubric(path: Optional[Path] = None) -> Dict[str, Any]:
    rubric_path = Path(path) if path else DEFAULT_RUBRIC_PATH
    with open(rubric_path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_score_sheets(sheets_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    sheets_path = Path(sheets_dir) if sheets_dir else DEFAULT_SHEETS_DIR
    sheets: List[Dict[str, Any]] = []
    if not sheets_path.exists():
        return sheets
    for sheet_file in sorted(sheets_path.glob("*.json")):
        try:
            with open(sheet_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            data["_file"] = sheet_file.name
            sheets.append(data)
        except Exception:
            continue
    return sheets


def _validate_sheet(sheet: Dict[str, Any], rubric: Dict[str, Any]) -> Dict[str, Any]:
    """Returns {valid, total, errors}. A sheet is valid only when completed,
    rubric-version-matched, and every criterion scored at a named anchor."""
    errors: List[str] = []
    if sheet.get("rubric_version") != rubric.get("rubric_version"):
        errors.append(f"rubric_version mismatch ({sheet.get('rubric_version')} != {rubric.get('rubric_version')})")
    if not sheet.get("completed"):
        return {"valid": False, "total": None, "errors": errors + ["sheet not marked completed"]}

    anchors = set(rubric.get("anchors", {}).keys())
    scores = sheet.get("scores") or {}
    values: List[float] = []
    for criterion in rubric.get("criteria", []):
        cid = criterion["id"]
        value = scores.get(cid)
        if value is None:
            errors.append(f"{cid} not scored")
            continue
        if str(int(value)) not in anchors:
            errors.append(f"{cid} score {value} is not a named anchor {sorted(anchors, key=int)}")
            continue
        values.append(float(value))
    if errors:
        return {"valid": False, "total": None, "errors": errors}
    return {"valid": True, "total": sum(values) / len(values), "errors": []}


def machine_supporting_metrics() -> Dict[str, Any]:
    """Machine-computed metrics that support (but do not replace) the human rubric."""
    try:
        from verifier.requirements.registry import RequirementRegistry

        registry = RequirementRegistry()
        return {
            "total_requirements": registry.count(),
            "automatable_count": registry.count_automatable(),
            "unautomatable_count": len(registry.get_unautomatable()),
            "automatable_ratio_pct": round(registry.get_automatable_ratio() * 100.0, 2),
            "standard_version": registry.metadata.get("version"),
        }
    except Exception as exc:  # registry unreadable -> annotate, never silently pass
        return {"error": f"registry metrics unavailable: {exc}"}


def score_rubric(
    rubric: Optional[Dict[str, Any]] = None,
    sheets: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Scores the rubric from independent sheets.

    Returns status "SCORED" with mean_total/per_rater_totals/agreement_points,
    or status "UNVERIFIABLE" when fewer than two valid sheets exist. Machine
    supporting metrics are always attached.
    """
    rubric = rubric or load_rubric()
    sheets = sheets if sheets is not None else load_score_sheets()
    min_raters = int(rubric.get("scoring", {}).get("min_raters", 2))

    per_rater: Dict[str, float] = {}
    rejections: List[str] = []
    for sheet in sheets:
        validation = _validate_sheet(sheet, rubric)
        if validation["valid"]:
            per_rater[str(sheet.get("rater_id", sheet.get("_file", "unknown")))] = validation["total"]
        else:
            rejections.append(
                f"{sheet.get('sheet_id', sheet.get('_file', 'unknown'))}: " + "; ".join(validation["errors"])
            )

    machine = machine_supporting_metrics()

    if len(per_rater) < min_raters:
        return {
            "status": "UNVERIFIABLE",
            "reason": (
                f"{len(per_rater)}/{min_raters} valid independent score sheets present; "
                "complete rubric/score_sheets/RATER-A.json and RATER-B.json (anchors 0/50/80/100), then re-run."
            ),
            "rubric_version": rubric.get("rubric_version"),
            "criteria_count": len(rubric.get("criteria", [])),
            "valid_sheets": len(per_rater),
            "rejected_sheets": rejections,
            "machine_supporting_metrics": machine,
        }

    totals = list(per_rater.values())
    mean_total = sum(totals) / len(totals)
    agreement = max(totals) - min(totals)
    return {
        "status": "SCORED",
        "rubric_version": rubric.get("rubric_version"),
        "criteria_count": len(rubric.get("criteria", [])),
        "per_rater_totals": {k: round(v, 2) for k, v in per_rater.items()},
        "mean_total": round(mean_total, 2),
        "agreement_points": round(agreement, 2),
        "rejected_sheets": rejections,
        "machine_supporting_metrics": machine,
    }
