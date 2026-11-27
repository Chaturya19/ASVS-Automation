"""
CYBER-64: Declared-Load Benchmark Harness (KPI-5 / KPI-6)

Drives the declared load profile (baselines/load_profile.json) against the
target endpoint with a monotonic high-resolution clock, measuring per-request
latency, the true error rate, statistical dispersion (mean / p50 / p95 / p99 /
std dev), and functional quality (response contract intact under load).

KPI conditions are evaluated by verifier.kpi_contract against the frozen O2
baseline; this module only produces raw condition-wise measurements.
"""

from __future__ import annotations

import json
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOAD_PROFILE_PATH = REPO_ROOT / "baselines" / "load_profile.json"

from verifier.kpi_contract import (  # noqa: E402
    evaluate_kpi5,
    evaluate_kpi6,
    load_o2_baseline,
    percentile_nearest_rank,
)


def load_load_profile(path: Optional[Path] = None) -> Dict[str, Any]:
    profile_path = Path(path) if path else DEFAULT_LOAD_PROFILE_PATH
    with open(profile_path, "r", encoding="utf-8") as f:
        return json.load(f)


def _single_request(client, profile: Dict[str, Any], lock: Optional[threading.Lock] = None) -> Dict[str, Any]:
    endpoint = profile["target"]["endpoint"]
    t0 = time.perf_counter_ns()
    status_code: Optional[int] = None
    error = False
    payload_ok = None
    try:
        resp = client.get(endpoint)
        status_code = getattr(resp, "status_code", None)
        error = status_code != profile["functional_probe"].get("expected_status", 200)
        if not error:
            try:
                body = resp.json()
                expected = profile["functional_probe"].get("expected_fields", [])
                payload_ok = all(k in body for k in expected)
            except Exception:
                payload_ok = False
    except Exception:
        error = True
    latency_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    return {
        "latency_ms": round(latency_ms, 3),
        "status_code": status_code if status_code is not None else 500,
        "error": error,
        "payload_ok": payload_ok,
    }


def _functional_probe(client, profile: Dict[str, Any]) -> Dict[str, Any]:
    probe = profile["functional_probe"]
    try:
        resp = client.get(probe["endpoint"])
        if resp.status_code != probe.get("expected_status", 200):
            return {"quality": "degraded", "detail": f"HTTP {resp.status_code}"}
        body = resp.json()
        missing = [k for k in probe.get("expected_fields", []) if k not in body]
        if missing:
            return {"quality": "degraded", "detail": f"missing fields: {missing}"}
        return {"quality": "equal", "detail": "response contract intact"}
    except Exception as exc:
        return {"quality": "unknown", "detail": f"functional probe failed: {exc}"}


def run_declared_load(client, profile: Optional[Dict[str, Any]] = None, is_live_network: bool = True) -> Dict[str, Any]:
    """Executes the declared load profile. Live clients run with real
    concurrency; in-process TestClients run sequentially (same declared request
    count) to avoid shared-portal contention skewing latency."""
    profile = profile or load_load_profile()
    requests_n = int(profile["load"]["requests"])
    concurrency = int(profile["load"]["concurrency"])

    trials: List[Dict[str, Any]] = []
    if is_live_network and concurrency > 1:
        lock = threading.Lock()
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futures = [pool.submit(_single_request, client, profile, lock) for _ in range(requests_n)]
            for fut in futures:
                trials.append(fut.result())
    else:
        for _ in range(requests_n):
            trials.append(_single_request(client, profile))

    for idx, trial in enumerate(trials, start=1):
        trial["trial_id"] = idx

    latencies = [t["latency_ms"] for t in trials]
    errors = sum(1 for t in trials if t["error"])
    stats = {
        "n": len(latencies),
        "mean_ms": round(statistics.mean(latencies), 3) if latencies else 0.0,
        "median_p50_ms": round(statistics.median(latencies), 3) if latencies else 0.0,
        "p95_ms": round(percentile_nearest_rank(latencies, 0.95), 3) if latencies else None,
        "p99_ms": round(percentile_nearest_rank(latencies, 0.99), 3) if latencies else None,
        "std_dev_ms": round(statistics.stdev(latencies), 3) if len(latencies) > 1 else 0.0,
        "sample_variance": round(statistics.stdev(latencies) ** 2, 4) if len(latencies) > 1 else 0.0,
        "error_rate": round(errors / len(trials), 4) if trials else 0.0,
        "error_rate_pct": round(errors / len(trials) * 100.0, 2) if trials else 0.0,
    }

    functional = _functional_probe(client, profile)

    measurement = {
        "profile_id": profile["profile_id"],
        "endpoint": profile["target"]["endpoint"],
        "concurrency": concurrency,
        "requests": len(trials),
        "errors": errors,
        "p95_ms": stats["p95_ms"],
        "error_rate": stats["error_rate"],
        "functional_quality": functional["quality"],
        "functional_detail": functional["detail"],
        "latency_stats": stats,
        "trials": trials,
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    return measurement


def evaluate_load_kpis(measurement: Dict[str, Any], baseline: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Returns KPI-5 / KPI-6 verdicts plus a compact dashboard-friendly summary."""
    baseline = baseline or load_o2_baseline()
    kpi5 = evaluate_kpi5(measurement, baseline)
    kpi6 = evaluate_kpi6(measurement, baseline)
    return {
        "kpi5_verdict": kpi5.to_dict(),
        "kpi6_verdict": kpi6.to_dict(),
        "summary": {
            "requests": measurement.get("requests"),
            "error_rate_pct": measurement.get("latency_stats", {}).get("error_rate_pct"),
            "p95_ms": measurement.get("p95_ms"),
            "functional_quality": measurement.get("functional_quality"),
            "declared_load_compliant": measurement.get("requests") == int(load_load_profile()["load"]["requests"]),
        },
    }
