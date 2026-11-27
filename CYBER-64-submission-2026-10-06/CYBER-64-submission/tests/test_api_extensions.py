"""
Tests for Extended API Endpoints
Covers:
- GET /api/requirements/{req_id} (Provenance inspection)
- POST /api/lifecycle/drift-demo (3-stage automated drift lifecycle)
- POST /api/negative-tests/run (NT-1 through NT-5 runner)
- POST /api/test-unverifiable-mutation (Aggressive unverifiable assertion)
- POST /api/benchmark/run (30-trial statistical benchmark)
"""

from fastapi.testclient import TestClient
from backend.app import app

client = TestClient(app)


def test_requirement_provenance_endpoint():
    # Valid requirement
    resp = client.get("/api/requirements/REQ-AUTH-001")
    assert resp.status_code == 200
    data = resp.json()
    assert data["requirement_id"] == "REQ-AUTH-001"
    assert data["asvs_level"] == "L1"
    assert "tool_provenance" in data
    assert "git_commit" in data
    assert "oracle_contract" in data

    # Non-existent requirement
    resp_404 = client.get("/api/requirements/REQ-NON-EXISTENT")
    assert resp_404.status_code == 404


def test_unverifiable_mutation_endpoint():
    resp = client.post("/api/test-unverifiable-mutation")
    assert resp.status_code == 200
    data = resp.json()
    assert data["invariant_verified"] is True
    assert data["assigned_status"] == "UNVERIFIABLE"
    assert data["gate_decision"] in ("HOLD", "BLOCK")
    assert "NEVER becomes PASS" in data["rule_proven"]


def test_negative_tests_runner_endpoint():
    resp = client.post("/api/negative-tests/run", json={"test_id": "ALL"})
    assert resp.status_code == 200
    data = resp.json()
    assert "results" in data
    assert len(data["results"]) == 5
    for r in data["results"]:
        assert r["passed"] is True
        assert r["evidence_hash"] is not None


def test_drift_lifecycle_demo_endpoint():
    resp = client.post("/api/lifecycle/drift-demo")
    assert resp.status_code == 200
    data = resp.json()
    assert data["lifecycle_status"] == "SUCCESSFULLY_DEMONSTRATED"
    stages = data["stages"]
    assert len(stages) == 3
    # Stage 1: Clean (Pass/Hold, 0 violations)
    assert stages[0]["violations_count"] == 0
    # Stage 2: Drift (Blocked, violations detected)
    assert stages[1]["gate_decision"] == "BLOCK"
    assert stages[1]["violations_count"] > 0
    # Stage 3: Remediated (Pass/Hold, 0 violations)
    assert stages[2]["violations_count"] == 0


def test_live_benchmark_endpoint():
    resp = client.post("/api/benchmark/run")
    assert resp.status_code == 200
    data = resp.json()
    assert data["trials_count"] == 30
    dist = data["statistical_distribution"]
    assert "mean_ms" in dist
    assert "p95_ms" in dist
    assert "p99_ms" in dist
    assert "std_dev_ms" in dist
    assert len(data["raw_trials"]) == 30
