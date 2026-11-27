"""
CYBER-64: KPI Contract Engine (KPI-1 .. KPI-6 vs frozen O2 reference)

Evaluates the six capstone KPIs against the versioned, frozen O2 baseline
(baselines/o2_reference.json). Every verdict follows the five-state decision
contract PASS / FAIL / UNVERIFIABLE / ERROR / HOLD with the no-default-pass
rule: a KPI is never reported PASS unless its measured evidence satisfies the
pass rule condition-wise, with trials and uncertainty recorded.

Aggregation precedence (worst case wins): ERROR > FAIL > UNVERIFIABLE > HOLD > PASS.
"""

from __future__ import annotations

import json
import math
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASELINE_PATH = REPO_ROOT / "baselines" / "o2_reference.json"

# Two-sided 95% t-critical values by degrees of freedom (small-sample CI).
_T_CRITICAL_95 = {
    1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365,
    8: 2.306, 9: 2.262, 10: 2.228, 11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145,
    15: 2.131, 16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086,
    21: 2.080, 22: 2.074, 23: 2.069, 24: 2.064, 25: 2.060, 26: 2.056,
    27: 2.052, 28: 2.048, 29: 2.045, 30: 2.042,
}


class KpiStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    UNVERIFIABLE = "UNVERIFIABLE"
    ERROR = "ERROR"
    HOLD = "HOLD"


_AGGREGATE_PRECEDENCE = (KpiStatus.ERROR, KpiStatus.FAIL, KpiStatus.UNVERIFIABLE, KpiStatus.HOLD)


def load_o2_baseline(path: Optional[Path] = None) -> Dict[str, Any]:
    """Loads the frozen O2 reference baseline; raises FileNotFoundError when absent."""
    baseline_path = Path(path) if path else DEFAULT_BASELINE_PATH
    with open(baseline_path, "r", encoding="utf-8") as f:
        return json.load(f)


def percentile_nearest_rank(values: Iterable[float], pct: float) -> float:
    """Nearest-rank percentile (ceil(pct*n)-th smallest value)."""
    ordered = sorted(float(v) for v in values)
    if not ordered:
        raise ValueError("percentile of empty sequence")
    rank = max(1, math.ceil(pct * len(ordered)))
    return ordered[min(rank, len(ordered)) - 1]


def mean_ci95(values: List[float]) -> Dict[str, Any]:
    """Mean with two-sided 95% t-based confidence interval and dispersion."""
    n = len(values)
    if n == 0:
        return {"n": 0, "mean": None, "std_dev": None, "ci95_low": None, "ci95_high": None, "half_width": None}
    mean = statistics.mean(values)
    if n == 1:
        return {"n": 1, "mean": mean, "std_dev": 0.0, "ci95_low": None, "ci95_high": None, "half_width": None}
    std_dev = statistics.stdev(values)
    t_crit = _T_CRITICAL_95.get(n - 1, 1.96)
    half_width = t_crit * std_dev / math.sqrt(n)
    return {
        "n": n,
        "mean": round(mean, 4),
        "std_dev": round(std_dev, 4),
        "ci95_low": round(mean - half_width, 4),
        "ci95_high": round(mean + half_width, 4),
        "half_width": round(half_width, 4),
    }


@dataclass
class KpiVerdict:
    kpi_id: str
    name: str
    status: KpiStatus
    measured: Any
    baseline: Any
    target_rule: str
    reason: str
    trials: int = 0
    uncertainty: Dict[str, Any] = field(default_factory=dict)
    evidence: Dict[str, Any] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kpi_id": self.kpi_id,
            "name": self.name,
            "status": self.status.value,
            "measured": self.measured,
            "baseline": self.baseline,
            "target_rule": self.target_rule,
            "reason": self.reason,
            "trials": self.trials,
            "uncertainty": self.uncertainty,
            "evidence": self.evidence,
            "notes": self.notes,
            "no_default_pass": True,
        }


def _verdict(
    kpi_id: str,
    name: str,
    status: KpiStatus,
    measured: Any,
    baseline: Any,
    target_rule: str,
    reason: str,
    trials: int = 0,
    uncertainty: Optional[Dict[str, Any]] = None,
    evidence: Optional[Dict[str, Any]] = None,
    notes: Optional[List[str]] = None,
) -> KpiVerdict:
    return KpiVerdict(
        kpi_id=kpi_id,
        name=name,
        status=status,
        measured=measured,
        baseline=baseline,
        target_rule=target_rule,
        reason=reason,
        trials=trials,
        uncertainty=uncertainty or {},
        evidence=evidence or {},
        notes=notes or [],
    )


# --------------------------------------------------------------------------
# KPI-1 — Mechanically automatable requirements (human rubric + machine metrics)
# --------------------------------------------------------------------------

def evaluate_kpi1(rubric_result: Optional[Dict[str, Any]], baseline: Dict[str, Any]) -> KpiVerdict:
    """KPI-1: rubric mean >= target AND >= score_o2 + min_delta, two agreeing raters.

    rubric_result comes from verifier.rubric.score_rubric(). When sheets are
    missing/incomplete the verdict is UNVERIFIABLE with the machine-computed
    supporting metrics attached — never a default pass.
    """
    cfg = baseline["kpis"]["KPI-1"]
    score_o2 = float(cfg["score_o2"])
    target_score = float(cfg["target_score"])
    min_delta = float(cfg["min_delta_points"])
    max_disagreement = float(cfg["max_rater_disagreement_points"])
    rule = f"score >= {target_score} AND score - {score_o2} >= {min_delta} AND rater disagreement <= {max_disagreement}"

    if not rubric_result or rubric_result.get("status") != "SCORED":
        machine = (rubric_result or {}).get("machine_supporting_metrics", {})
        reason = (rubric_result or {}).get(
            "reason",
            "Rubric score sheets are missing or incomplete; KPI-1 requires two independent raters (rubric/score_sheets/RATER-A.json, RATER-B.json).",
        )
        return _verdict(
            "KPI-1", cfg["name"], KpiStatus.UNVERIFIABLE,
            measured="not scored",
            baseline=f"{score_o2}/100",
            target_rule=rule,
            reason=reason,
            trials=0,
            evidence={"machine_supporting_metrics": machine, "rubric_file": cfg["rubric_file"]},
            notes=["Human-scored artifact pending independent raters; machine metrics shown for support only."],
        )

    mean_total = float(rubric_result["mean_total"])
    agreement = float(rubric_result["agreement_points"])
    uncertainty = {"rater_totals": rubric_result.get("per_rater_totals", {}), "agreement_points": agreement}
    evidence = {"machine_supporting_metrics": rubric_result.get("machine_supporting_metrics", {}),
                "rubric_version": rubric_result.get("rubric_version")}

    if agreement > max_disagreement:
        return _verdict(
            "KPI-1", cfg["name"], KpiStatus.HOLD,
            measured=round(mean_total, 2),
            baseline=f"{score_o2}/100",
            target_rule=rule,
            reason=f"Independent raters disagree by {round(agreement, 2)} points (> {max_disagreement}); adjudication required before any pass.",
            trials=len(rubric_result.get("per_rater_totals", {})),
            uncertainty=uncertainty, evidence=evidence,
        )

    delta = mean_total - score_o2
    meets_abs = mean_total >= target_score
    meets_delta = delta >= min_delta
    status = KpiStatus.PASS if (meets_abs and meets_delta) else KpiStatus.FAIL
    reason = (
        f"Rubric mean {round(mean_total, 2)}/100 vs O2 {score_o2}/100 (delta {round(delta, 2):+}); "
        + ("both absolute and delta conditions satisfied." if status == KpiStatus.PASS
           else "shortfall: " + "; ".join(
               [c for c, ok in (
                   (f"absolute < {target_score}", meets_abs),
                   (f"delta < +{min_delta}", meets_delta),
               ) if not ok]
           ) + ".")
    )
    return _verdict(
        "KPI-1", cfg["name"], status,
        measured=round(mean_total, 2),
        baseline=f"{score_o2}/100",
        target_rule=rule,
        reason=reason,
        trials=len(rubric_result.get("per_rater_totals", {})),
        uncertainty=uncertainty, evidence=evidence,
    )


# --------------------------------------------------------------------------
# KPI-2 — Seeded-violation detection rate
# --------------------------------------------------------------------------

def evaluate_kpi2(measurement: Optional[Dict[str, Any]], baseline: Dict[str, Any]) -> KpiVerdict:
    """KPI-2: >= +5% relative detection improvement over O2, OR non-inferiority
    within tolerance paired with >= 20% gain on the paired resource KPI."""
    cfg = baseline["kpis"]["KPI-2"]
    o2_rate = float(cfg["detection_rate_o2"])
    min_rel = float(cfg["min_relative_improvement"])
    tolerance = float(cfg["non_inferiority_tolerance"])
    min_res_gain = float(cfg["min_paired_resource_gain"])
    rule = (f"detection_rate >= {round(o2_rate * (1 + min_rel), 4)} (=O2 x 1.05) "
            f"OR (rate >= {round(o2_rate - tolerance, 4)} AND paired resource gain >= {min_res_gain})")

    if not measurement or measurement.get("total", 0) <= 0:
        return _verdict(
            "KPI-2", cfg["name"], KpiStatus.HOLD,
            measured="not measured",
            baseline=o2_rate,
            target_rule=rule,
            reason="No seeded-violation campaign results available; run the acceptance campaign (POST /api/acceptance/run).",
        )

    detected = int(measurement["detected"])
    total = int(measurement["total"])
    rate = detected / total
    rel_improvement = (rate - o2_rate) / o2_rate if o2_rate > 0 else float("inf")
    evidence = {
        "manifest": cfg["manifest_file"],
        "fixture_version": measurement.get("fixture_version"),
        "instances_detected": detected,
        "instances_total": total,
        "relative_improvement": round(rel_improvement, 4),
        "per_instance": measurement.get("per_instance", []),
    }

    if rel_improvement >= min_rel:
        return _verdict(
            "KPI-2", cfg["name"], KpiStatus.PASS,
            measured=round(rate, 4), baseline=o2_rate, target_rule=rule,
            reason=f"Detection {detected}/{total} ({round(rate * 100, 1)}%); relative improvement {round(rel_improvement * 100, 1)}% >= 5%.",
            trials=total, uncertainty={"note": "Census over frozen fixture set (no sampling uncertainty)."},
            evidence=evidence,
        )

    non_inferior = rate >= (o2_rate - tolerance)
    paired = measurement.get("paired_resource") or {}
    paired_gain = paired.get("gain")
    if non_inferior and paired_gain is not None and float(paired_gain) >= min_res_gain:
        return _verdict(
            "KPI-2", cfg["name"], KpiStatus.PASS,
            measured=round(rate, 4), baseline=o2_rate, target_rule=rule,
            reason=f"Non-inferior detection ({round(rate * 100, 1)}% vs O2 {round(o2_rate * 100, 1)}%) paired with {round(float(paired_gain) * 100, 1)}% resource gain.",
            trials=total, uncertainty={"non_inferiority_tolerance": tolerance}, evidence=evidence,
        )
    if non_inferior:
        return _verdict(
            "KPI-2", cfg["name"], KpiStatus.HOLD,
            measured=round(rate, 4), baseline=o2_rate, target_rule=rule,
            reason="Detection is non-inferior but under the +5% relative bar; the paired-resource alternative branch lacks measured data.",
            trials=total, evidence=evidence,
        )
    return _verdict(
        "KPI-2", cfg["name"], KpiStatus.FAIL,
        measured=round(rate, 4), baseline=o2_rate, target_rule=rule,
        reason=f"Detection {round(rate * 100, 1)}% is below O2 {round(o2_rate * 100, 1)}% minus tolerance; no branch of the pass rule holds.",
        trials=total, evidence=evidence,
    )


# --------------------------------------------------------------------------
# KPI-3 — False-pass rate (target zero)
# --------------------------------------------------------------------------

def evaluate_kpi3(measurement: Optional[Dict[str, Any]], baseline: Dict[str, Any]) -> KpiVerdict:
    """KPI-3: zero false passes on versioned fixtures checked by an independent oracle."""
    cfg = baseline["kpis"]["KPI-3"]
    o2_rate = float(cfg["false_pass_rate_o2"])
    min_pp = float(cfg["min_absolute_improvement_pp"])
    rule = f"false_pass_rate == 0.0 (>= O2 + {min_pp}pp improvement)"

    if not measurement or measurement.get("total", 0) <= 0:
        return _verdict(
            "KPI-3", cfg["name"], KpiStatus.HOLD,
            measured="not measured", baseline=o2_rate, target_rule=rule,
            reason="No false-pass campaign results available; run the acceptance campaign.",
        )
    if not measurement.get("fixtures_versioned") or not measurement.get("oracle_independent"):
        return _verdict(
            "KPI-3", cfg["name"], KpiStatus.HOLD,
            measured="prerequisites missing", baseline=o2_rate, target_rule=rule,
            reason=("KPI-3 requires versioned fixtures AND an independent oracle; missing: "
                    + ", ".join([n for n, ok in (("versioned fixtures", measurement.get("fixtures_versioned")),
                                                 ("independent oracle", measurement.get("oracle_independent"))) if not ok])),
        )

    false_passes = int(measurement["false_passes"])
    total = int(measurement["total"])
    rate = false_passes / total
    improvement_pp = (o2_rate - rate) * 100.0
    evidence = {
        "manifest": "fixtures/seeded_violations.json",
        "fixture_version": measurement.get("fixture_version"),
        "false_pass_ids": measurement.get("false_pass_ids", []),
        "improvement_pp_vs_o2": round(improvement_pp, 4),
        "oracle": measurement.get("oracle_name", "IndependentVerificationOracle"),
    }

    if false_passes == 0:
        return _verdict(
            "KPI-3", cfg["name"], KpiStatus.PASS,
            measured=0.0, baseline=o2_rate, target_rule=rule,
            reason=f"Zero false passes across {total} seeded violations; improvement {round(improvement_pp, 2)}pp vs O2.",
            trials=total, evidence=evidence,
        )
    return _verdict(
        "KPI-3", cfg["name"], KpiStatus.FAIL,
        measured=round(rate, 4), baseline=o2_rate, target_rule=rule,
        reason=f"{false_passes}/{total} seeded violations were falsely reported PASS (IDs: {', '.join(measurement.get('false_pass_ids', [])) or 'n/a'}); target is zero.",
        trials=total, evidence=evidence,
    )


# --------------------------------------------------------------------------
# KPI-4 — Recovery success rate under fault injection
# --------------------------------------------------------------------------

def evaluate_kpi4(measurement: Optional[Dict[str, Any]], baseline: Dict[str, Any]) -> KpiVerdict:
    """KPI-4: recovery success rate >= O2 + 3pp over the injected fault campaign."""
    cfg = baseline["kpis"]["KPI-4"]
    o2_rate = float(cfg["recovery_success_rate_o2"])
    min_pp = float(cfg["min_absolute_improvement_pp"])
    min_faults = int(cfg["min_faults_injected"])
    target_rate = o2_rate + min_pp / 100.0
    rule = f"recovery_rate >= {round(target_rate, 4)} (=O2 + {min_pp}pp), faults >= {min_faults}"

    if not measurement or measurement.get("faults", 0) <= 0:
        return _verdict(
            "KPI-4", cfg["name"], KpiStatus.HOLD,
            measured="not measured", baseline=o2_rate, target_rule=rule,
            reason="No fault-injection results available; run the acceptance campaign.",
        )
    faults = int(measurement["faults"])
    if faults < min_faults:
        return _verdict(
            "KPI-4", cfg["name"], KpiStatus.HOLD,
            measured=f"{faults} faults", baseline=o2_rate, target_rule=rule,
            reason=f"Only {faults} fault(s) injected; at least {min_faults} are required for a valid condition-wise measurement.",
            trials=faults,
        )
    successes = int(measurement["successes"])
    rate = successes / faults
    evidence = {"fault_campaign": measurement.get("faults_detail", []),
                "recovery_evidence_ids": measurement.get("recovery_evidence_ids", [])}
    if rate >= target_rate:
        return _verdict(
            "KPI-4", cfg["name"], KpiStatus.PASS,
            measured=round(rate, 4), baseline=o2_rate, target_rule=rule,
            reason=f"Recovered from {successes}/{faults} injected faults ({round(rate * 100, 1)}%) >= target {round(target_rate * 100, 1)}%.",
            trials=faults, evidence=evidence,
        )
    return _verdict(
        "KPI-4", cfg["name"], KpiStatus.FAIL,
        measured=round(rate, 4), baseline=o2_rate, target_rule=rule,
        reason=f"Recovered from {successes}/{faults} faults ({round(rate * 100, 1)}%) < target {round(target_rate * 100, 1)}%.",
        trials=faults, evidence=evidence,
    )


# --------------------------------------------------------------------------
# KPI-5 — Service error rate at declared load
# --------------------------------------------------------------------------

def evaluate_kpi5(measurement: Optional[Dict[str, Any]], baseline: Dict[str, Any]) -> KpiVerdict:
    """KPI-5: error rate at declared load <= 0.80 x O2 error rate."""
    cfg = baseline["kpis"]["KPI-5"]
    o2_rate = float(cfg["error_rate_o2"])
    max_ratio = float(cfg["max_ratio_of_o2"])
    threshold = o2_rate * max_ratio
    rule = f"error_rate <= {round(threshold, 4)} (=0.80 x O2 {o2_rate})"

    if not measurement or measurement.get("requests", 0) <= 0:
        return _verdict(
            "KPI-5", cfg["name"], KpiStatus.HOLD,
            measured="not measured", baseline=o2_rate, target_rule=rule,
            reason="No declared-load results available; run the benchmark (POST /api/benchmark/run).",
        )
    requests = int(measurement["requests"])
    errors = int(measurement["errors"])
    rate = errors / requests
    uncertainty = _proportion_ci95(errors, requests)
    evidence = {"load_profile": measurement.get("profile_id"),
                "concurrency": measurement.get("concurrency"),
                "endpoint": measurement.get("endpoint"),
                "functional_quality": measurement.get("functional_quality")}
    if rate <= threshold:
        return _verdict(
            "KPI-5", cfg["name"], KpiStatus.PASS,
            measured=round(rate, 4), baseline=o2_rate, target_rule=rule,
            reason=f"{errors}/{requests} errors ({round(rate * 100, 2)}%) <= {round(threshold * 100, 2)}% threshold.",
            trials=requests, uncertainty=uncertainty, evidence=evidence,
        )
    return _verdict(
        "KPI-5", cfg["name"], KpiStatus.FAIL,
        measured=round(rate, 4), baseline=o2_rate, target_rule=rule,
        reason=f"{errors}/{requests} errors ({round(rate * 100, 2)}%) exceed {round(threshold * 100, 2)}% threshold.",
        trials=requests, uncertainty=uncertainty, evidence=evidence,
    )


# --------------------------------------------------------------------------
# KPI-6 — Request latency p95 at declared load
# --------------------------------------------------------------------------

def evaluate_kpi6(measurement: Optional[Dict[str, Any]], baseline: Dict[str, Any]) -> KpiVerdict:
    """KPI-6: p95 latency <= 0.80 x O2 at equal/better functional quality."""
    cfg = baseline["kpis"]["KPI-6"]
    o2_p95 = float(cfg["p95_ms_o2"])
    max_ratio = float(cfg["max_ratio_of_o2"])
    threshold = o2_p95 * max_ratio
    rule = f"p95 <= {round(threshold, 2)} ms (=0.80 x O2 {o2_p95} ms) at equal-or-better functional quality"

    if not measurement or measurement.get("requests", 0) <= 0 or measurement.get("p95_ms") is None:
        return _verdict(
            "KPI-6", cfg["name"], KpiStatus.HOLD,
            measured="not measured", baseline=o2_p95, target_rule=rule,
            reason="No declared-load latency results available; run the benchmark (POST /api/benchmark/run).",
        )
    if measurement.get("requests", 0) < 30:
        return _verdict(
            "KPI-6", cfg["name"], KpiStatus.HOLD,
            measured=f"{measurement.get('requests')} requests", baseline=o2_p95, target_rule=rule,
            reason="Fewer than 30 requests were measured; the declared load profile requires >= 30 for a valid p95.",
            trials=int(measurement.get("requests", 0)),
        )

    quality = measurement.get("functional_quality", "unknown")
    p95 = float(measurement["p95_ms"])
    uncertainty = measurement.get("latency_stats", {})
    evidence = {"load_profile": measurement.get("profile_id"),
                "concurrency": measurement.get("concurrency"),
                "endpoint": measurement.get("endpoint"),
                "functional_quality": quality}

    if quality == "degraded":
        return _verdict(
            "KPI-6", cfg["name"], KpiStatus.FAIL,
            measured=round(p95, 3), baseline=o2_p95, target_rule=rule,
            reason="Functional quality degraded under load; the latency comparison is invalid and the pass rule (equal-or-better quality) is unmet.",
            trials=int(measurement["requests"]), uncertainty=uncertainty, evidence=evidence,
        )
    if quality == "unknown":
        return _verdict(
            "KPI-6", cfg["name"], KpiStatus.HOLD,
            measured=round(p95, 3), baseline=o2_p95, target_rule=rule,
            reason="Functional quality under load could not be verified; refusing a latency-only pass.",
            trials=int(measurement["requests"]), uncertainty=uncertainty, evidence=evidence,
        )
    if p95 <= threshold:
        return _verdict(
            "KPI-6", cfg["name"], KpiStatus.PASS,
            measured=round(p95, 3), baseline=o2_p95, target_rule=rule,
            reason=f"p95 {round(p95, 3)} ms <= {round(threshold, 2)} ms threshold at {quality} functional quality.",
            trials=int(measurement["requests"]), uncertainty=uncertainty, evidence=evidence,
        )
    return _verdict(
        "KPI-6", cfg["name"], KpiStatus.FAIL,
        measured=round(p95, 3), baseline=o2_p95, target_rule=rule,
        reason=f"p95 {round(p95, 3)} ms exceeds {round(threshold, 2)} ms threshold.",
        trials=int(measurement["requests"]), uncertainty=uncertainty, evidence=evidence,
    )


def _proportion_ci95(successes: int, n: int) -> Dict[str, Any]:
    """Wilson score 95% interval for a binomial proportion."""
    if n <= 0:
        return {}
    z = 1.96
    phat = successes / n
    denom = 1 + z * z / n
    center = (phat + z * z / (2 * n)) / denom
    half = (z / denom) * math.sqrt(phat * (1 - phat) / n + z * z / (4 * n * n))
    return {
        "n": n,
        "rate": round(phat, 4),
        "ci95_low": round(max(0.0, center - half), 4),
        "ci95_high": round(min(1.0, center + half), 4),
        "method": "wilson_score",
    }


# --------------------------------------------------------------------------
# Contract aggregation
# --------------------------------------------------------------------------

def evaluate_contract(
    measurements: Dict[str, Any],
    baseline: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluates all six KPIs from a measurement bundle and aggregates the contract.

    Bundle keys: kpi1 (rubric result), kpi2 (seeded measurement), kpi3 (false-pass
    measurement), kpi4 (fault campaign), kpi5 (load measurement), kpi6 (load
    measurement). Missing keys resolve to HOLD/UNVERIFIABLE — never PASS.
    """
    baseline = baseline or load_o2_baseline()
    verdicts = [
        evaluate_kpi1(measurements.get("kpi1"), baseline),
        evaluate_kpi2(measurements.get("kpi2"), baseline),
        evaluate_kpi3(measurements.get("kpi3"), baseline),
        evaluate_kpi4(measurements.get("kpi4"), baseline),
        evaluate_kpi5(measurements.get("kpi5"), baseline),
        evaluate_kpi6(measurements.get("kpi6"), baseline),
    ]

    def _aggregate(subset: List[KpiVerdict]) -> KpiStatus:
        overall = KpiStatus.PASS
        for status in _AGGREGATE_PRECEDENCE:
            if any(v.status == status for v in subset):
                overall = status
                break
        return overall

    overall = _aggregate(verdicts)
    # KPI-1 depends on human rater sheets; the mechanical contract reports the
    # status of the five fully-machine-evaluated KPIs separately so a pending
    # human artifact never blocks visibility of the mechanical result.
    mechanical = _aggregate([v for v in verdicts if v.kpi_id != "KPI-1"])

    counts: Dict[str, int] = {}
    for v in verdicts:
        counts[v.status.value] = counts.get(v.status.value, 0) + 1

    return {
        "contract_id": f"KPI-CONTRACT-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "baseline_id": baseline.get("baseline_id"),
        "standard": baseline.get("standard"),
        "overall_status": overall.value,
        "overall_status_mechanical": mechanical.value,
        "mechanical_scope": ["KPI-2", "KPI-3", "KPI-4", "KPI-5", "KPI-6"],
        "counts": counts,
        "no_default_pass": True,
        "verdicts": [v.to_dict() for v in verdicts],
    }
