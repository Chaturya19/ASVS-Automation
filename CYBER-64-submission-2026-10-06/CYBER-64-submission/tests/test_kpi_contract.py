"""
Tests for the six-KPI acceptance contract engine and its API surface.
Covers:
- verifier.kpi_contract: evaluate_kpi1..6 PASS/FAIL/HOLD/UNVERIFIABLE rules
- Aggregation precedence and the no-default-pass rule
- GET /api/kpis/contract   (live contract against the frozen O2 baseline)
- GET /api/acceptance/latest (latest campaign manifest pointer)
"""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app import app
from verifier.kpi_contract import (
    KpiStatus,
    evaluate_contract,
    evaluate_kpi1,
    evaluate_kpi2,
    evaluate_kpi3,
    evaluate_kpi4,
    evaluate_kpi5,
    evaluate_kpi6,
    load_o2_baseline,
    mean_ci95,
    percentile_nearest_rank,
)

client = TestClient(app)
BASELINE = load_o2_baseline()
REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# KPI-1 — human rubric gate
# ---------------------------------------------------------------------------

def test_kpi1_missing_sheets_unverifiable_never_pass():
    verdict = evaluate_kpi1(None, BASELINE)
    assert verdict.status == KpiStatus.UNVERIFIABLE
    assert verdict.measured == "not scored"
    assert "RATER-A" in verdict.reason or "score sheets" in verdict.reason


def test_kpi1_scored_above_target_and_delta_passes():
    result = {
        "status": "SCORED",
        "mean_total": 86.0,
        "agreement_points": 4.0,
        "per_rater_totals": {"RATER-A": 84.0, "RATER-B": 88.0},
    }
    verdict = evaluate_kpi1(result, BASELINE)
    assert verdict.status == KpiStatus.PASS
    assert verdict.measured == 86.0


def test_kpi1_below_absolute_target_fails():
    result = {
        "status": "SCORED",
        "mean_total": 78.0,
        "agreement_points": 2.0,
        "per_rater_totals": {"RATER-A": 77.0, "RATER-B": 79.0},
    }
    verdict = evaluate_kpi1(result, BASELINE)
    assert verdict.status == KpiStatus.FAIL
    assert "shortfall" in verdict.reason


def test_kpi1_rater_disagreement_forces_hold():
    result = {
        "status": "SCORED",
        "mean_total": 85.0,
        "agreement_points": 15.0,
        "per_rater_totals": {"RATER-A": 77.5, "RATER-B": 92.5},
    }
    verdict = evaluate_kpi1(result, BASELINE)
    assert verdict.status == KpiStatus.HOLD


# ---------------------------------------------------------------------------
# KPI-2 — seeded-violation detection rate
# ---------------------------------------------------------------------------

def test_kpi2_missing_campaign_holds():
    assert evaluate_kpi2(None, BASELINE).status == KpiStatus.HOLD
    assert evaluate_kpi2({"detected": 0, "total": 0}, BASELINE).status == KpiStatus.HOLD


def test_kpi2_full_detection_passes_relative_bar():
    verdict = evaluate_kpi2(
        {"detected": 7, "total": 7, "fixture_version": "1.0", "per_instance": []}, BASELINE
    )
    assert verdict.status == KpiStatus.PASS
    assert verdict.measured == 1.0


def test_kpi2_non_inferior_without_paired_data_holds():
    verdict = evaluate_kpi2({"detected": 5, "total": 7}, BASELINE)
    assert verdict.status == KpiStatus.HOLD  # 71.4% is inside tolerance but under the +5% bar


def test_kpi2_below_tolerance_fails():
    verdict = evaluate_kpi2({"detected": 4, "total": 7}, BASELINE)
    assert verdict.status == KpiStatus.FAIL


def test_kpi2_non_inferior_with_paired_resource_gain_passes():
    verdict = evaluate_kpi2(
        {"detected": 7, "total": 10, "paired_resource": {"gain": 0.25}}, BASELINE
    )
    assert verdict.status == KpiStatus.PASS


# ---------------------------------------------------------------------------
# KPI-3 — false-pass rate (target zero)
# ---------------------------------------------------------------------------

def test_kpi3_missing_measurement_holds():
    assert evaluate_kpi3(None, BASELINE).status == KpiStatus.HOLD


def test_kpi3_missing_prerequisites_holds():
    verdict = evaluate_kpi3(
        {"false_passes": 0, "total": 7, "fixtures_versioned": False, "oracle_independent": True},
        BASELINE,
    )
    assert verdict.status == KpiStatus.HOLD
    assert "versioned fixtures" in verdict.reason


def test_kpi3_zero_false_passes_passes():
    verdict = evaluate_kpi3(
        {"false_passes": 0, "total": 7, "fixtures_versioned": True, "oracle_independent": True},
        BASELINE,
    )
    assert verdict.status == KpiStatus.PASS
    assert verdict.measured == 0.0


def test_kpi3_any_false_pass_fails():
    verdict = evaluate_kpi3(
        {
            "false_passes": 1,
            "total": 7,
            "fixtures_versioned": True,
            "oracle_independent": True,
            "false_pass_ids": ["SV-004"],
        },
        BASELINE,
    )
    assert verdict.status == KpiStatus.FAIL
    assert "SV-004" in verdict.reason


# ---------------------------------------------------------------------------
# KPI-4 — recovery success rate under fault injection
# ---------------------------------------------------------------------------

def test_kpi4_missing_campaign_holds():
    assert evaluate_kpi4(None, BASELINE).status == KpiStatus.HOLD


def test_kpi4_insufficient_faults_holds():
    verdict = evaluate_kpi4({"faults": 2, "successes": 2}, BASELINE)
    assert verdict.status == KpiStatus.HOLD
    assert "at least 3" in verdict.reason


def test_kpi4_full_recovery_passes():
    verdict = evaluate_kpi4({"faults": 5, "successes": 5}, BASELINE)
    assert verdict.status == KpiStatus.PASS
    assert verdict.measured == 1.0


def test_kpi4_below_o2_plus_margin_fails():
    verdict = evaluate_kpi4({"faults": 5, "successes": 4}, BASELINE)
    assert verdict.status == KpiStatus.FAIL


# ---------------------------------------------------------------------------
# KPI-5 / KPI-6 — declared-load envelope
# ---------------------------------------------------------------------------

def test_kpi5_missing_benchmark_holds():
    assert evaluate_kpi5(None, BASELINE).status == KpiStatus.HOLD


def test_kpi5_zero_errors_passes():
    verdict = evaluate_kpi5({"requests": 30, "errors": 0}, BASELINE)
    assert verdict.status == KpiStatus.PASS
    assert verdict.uncertainty.get("method") == "wilson_score"


def test_kpi5_error_rate_above_threshold_fails():
    verdict = evaluate_kpi5({"requests": 30, "errors": 2}, BASELINE)
    assert verdict.status == KpiStatus.FAIL


def test_kpi6_missing_or_too_few_requests_holds():
    assert evaluate_kpi6(None, BASELINE).status == KpiStatus.HOLD
    assert evaluate_kpi6({"requests": 10, "p95_ms": 100.0}, BASELINE).status == KpiStatus.HOLD


def test_kpi6_latency_within_budget_passes():
    verdict = evaluate_kpi6(
        {"requests": 30, "p95_ms": 200.0, "functional_quality": "equal"}, BASELINE
    )
    assert verdict.status == KpiStatus.PASS


def test_kpi6_latency_over_budget_fails():
    verdict = evaluate_kpi6(
        {"requests": 30, "p95_ms": 300.0, "functional_quality": "equal"}, BASELINE
    )
    assert verdict.status == KpiStatus.FAIL


def test_kpi6_degraded_quality_fails_even_with_good_latency():
    verdict = evaluate_kpi6(
        {"requests": 30, "p95_ms": 100.0, "functional_quality": "degraded"}, BASELINE
    )
    assert verdict.status == KpiStatus.FAIL


def test_kpi6_unknown_quality_refuses_latency_only_pass():
    verdict = evaluate_kpi6({"requests": 30, "p95_ms": 100.0}, BASELINE)
    assert verdict.status == KpiStatus.HOLD


# ---------------------------------------------------------------------------
# No-default-pass and aggregation precedence
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "evaluator",
    [evaluate_kpi1, evaluate_kpi2, evaluate_kpi3, evaluate_kpi4, evaluate_kpi5, evaluate_kpi6],
)
def test_no_default_pass_on_missing_measurements(evaluator):
    verdict = evaluator(None, BASELINE)
    assert verdict.status != KpiStatus.PASS
    assert verdict.status in (KpiStatus.HOLD, KpiStatus.UNVERIFIABLE)
    assert verdict.to_dict()["no_default_pass"] is True


def _passing_bundle():
    return {
        "kpi1": {
            "status": "SCORED",
            "mean_total": 85.0,
            "agreement_points": 3.0,
            "per_rater_totals": {"RATER-A": 84.0, "RATER-B": 86.0},
        },
        "kpi2": {"detected": 7, "total": 7, "fixture_version": "1.0", "per_instance": []},
        "kpi3": {"false_passes": 0, "total": 7, "fixtures_versioned": True, "oracle_independent": True},
        "kpi4": {"faults": 5, "successes": 5},
        "kpi5": {"requests": 30, "errors": 0},
        "kpi6": {"requests": 30, "p95_ms": 100.0, "functional_quality": "equal"},
    }


def test_contract_all_kpis_pass():
    contract = evaluate_contract(_passing_bundle(), BASELINE)
    assert contract["overall_status"] == "PASS"
    assert contract["overall_status_mechanical"] == "PASS"
    assert contract["counts"] == {"PASS": 6}
    assert contract["no_default_pass"] is True
    assert contract["mechanical_scope"] == ["KPI-2", "KPI-3", "KPI-4", "KPI-5", "KPI-6"]


def test_contract_empty_bundle_never_passes():
    contract = evaluate_contract({}, BASELINE)
    assert contract["overall_status"] != "PASS"
    assert contract["overall_status_mechanical"] != "PASS"
    statuses = {v["kpi_id"]: v["status"] for v in contract["verdicts"]}
    assert statuses["KPI-1"] == "UNVERIFIABLE"
    for kpi_id in ["KPI-2", "KPI-3", "KPI-4", "KPI-5", "KPI-6"]:
        assert statuses[kpi_id] == "HOLD"


def test_contract_fail_beats_unverifiable():
    bundle = _passing_bundle()
    bundle["kpi3"] = {"false_passes": 1, "total": 7, "fixtures_versioned": True, "oracle_independent": True}
    contract = evaluate_contract(bundle, BASELINE)
    assert contract["overall_status"] == "FAIL"
    assert contract["overall_status_mechanical"] == "FAIL"


def test_contract_human_gate_does_not_block_mechanical_result():
    bundle = _passing_bundle()
    bundle.pop("kpi1")
    contract = evaluate_contract(bundle, BASELINE)
    assert contract["overall_status"] == "UNVERIFIABLE"
    assert contract["overall_status_mechanical"] == "PASS"


def test_contract_verdict_shape_and_counts_sum():
    contract = evaluate_contract(_passing_bundle(), BASELINE)
    assert len(contract["verdicts"]) == 6
    assert sum(contract["counts"].values()) == 6
    for verdict in contract["verdicts"]:
        assert verdict["status"] in {s.value for s in KpiStatus}
        assert verdict["no_default_pass"] is True
        assert verdict["reason"]


# ---------------------------------------------------------------------------
# Statistical helpers
# ---------------------------------------------------------------------------

def test_percentile_nearest_rank():
    assert percentile_nearest_rank(range(1, 101), 0.95) == 95.0
    assert percentile_nearest_rank([1, 2, 3, 4], 0.5) == 2.0
    with pytest.raises(ValueError):
        percentile_nearest_rank([], 0.95)


def test_mean_ci95_boundaries():
    empty = mean_ci95([])
    assert empty["n"] == 0 and empty["mean"] is None
    single = mean_ci95([10.0])
    assert single["n"] == 1 and single["ci95_low"] is None
    pair = mean_ci95([10.0, 20.0])
    assert pair["n"] == 2 and pair["mean"] == 15.0
    assert pair["ci95_low"] < pair["mean"] < pair["ci95_high"]


# ---------------------------------------------------------------------------
# API surface — GET /api/kpis/contract, GET /api/acceptance/latest
# ---------------------------------------------------------------------------

VALID_STATES = {"PASS", "FAIL", "UNVERIFIABLE", "ERROR", "HOLD"}


def test_contract_endpoint_live_shape():
    resp = client.get("/api/kpis/contract")
    assert resp.status_code == 200
    contract = resp.json()
    assert contract["no_default_pass"] is True
    assert contract["overall_status"] in VALID_STATES
    assert contract["overall_status_mechanical"] in VALID_STATES
    assert contract["mechanical_scope"] == ["KPI-2", "KPI-3", "KPI-4", "KPI-5", "KPI-6"]
    assert "kpi1" in contract["measurement_sources"]

    verdicts = {v["kpi_id"]: v for v in contract["verdicts"]}
    assert list(verdicts.keys()) == ["KPI-1", "KPI-2", "KPI-3", "KPI-4", "KPI-5", "KPI-6"]
    for verdict in verdicts.values():
        assert verdict["status"] in VALID_STATES
        assert verdict["no_default_pass"] is True

    from verifier.rubric import score_rubric

    if score_rubric()["status"] != "SCORED":
        assert verdicts["KPI-1"]["status"] == "UNVERIFIABLE"


def test_contract_endpoint_fails_closed_without_baseline(monkeypatch):
    import verifier.kpi_contract as kpi_contract

    monkeypatch.setattr(kpi_contract, "DEFAULT_BASELINE_PATH", Path("missing-baseline.json"))
    resp = client.get("/api/kpis/contract")
    assert resp.status_code == 503
    assert "baseline" in resp.json()["detail"].lower()


def test_latest_acceptance_endpoint_pointer_contract():
    pointer_file = REPO_ROOT / "acceptance" / "latest.json"
    resp = client.get("/api/acceptance/latest")
    if not pointer_file.exists():
        assert resp.status_code == 404
        return
    assert resp.status_code == 200
    manifest = resp.json()
    pointer = json.loads(pointer_file.read_text(encoding="utf-8"))
    assert manifest["campaign_id"] == pointer["campaign_id"]
    assert manifest["campaign_id"].startswith("ACC-")
    assert isinstance(manifest["acceptance_criteria"], list)
    for item in manifest["acceptance_criteria"]:
        assert item["status"] in VALID_STATES
    assert manifest["contract"]["overall_status"] in VALID_STATES


def test_contract_endpoint_campaign_id_matches_latest_pointer():
    pointer_file = REPO_ROOT / "acceptance" / "latest.json"
    if not pointer_file.exists():
        pytest.skip("no acceptance campaign has been run in this checkout")
    pointer = json.loads(pointer_file.read_text(encoding="utf-8"))
    resp = client.get("/api/kpis/contract")
    assert resp.status_code == 200
    assert resp.json()["campaign_id"] == pointer["campaign_id"]
