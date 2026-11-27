"""
Tests for Audit Trail & SIEM Evidence Export endpoints.
Covers:
- GET  /api/audit/events          (filtered, paged audit read)
- GET  /api/audit/export          (JSONL / CSV downloads)
- POST /api/siem/export           (consolidated alerts + traces + evidence package)
- GET  /api/siem/exports[/{id}]   (retained exports listing and download)
"""

import hashlib
import json

from fastapi.testclient import TestClient
from backend.app import app

client = TestClient(app)


def test_audit_events_filtered_listing():
    resp = client.get("/api/audit/events", params={"limit": 5})
    assert resp.status_code == 200
    data = resp.json()
    assert set(["events", "total", "limit", "offset", "filters", "available_actions"]).issubset(data.keys())
    assert data["limit"] == 5
    assert isinstance(data["available_actions"], list)
    assert len(data["events"]) <= 5


def test_audit_events_action_filter_matches():
    resp = client.get("/api/audit/events", params={"action": "LOGIN_FAILED", "limit": 20})
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] >= len(data["events"])
    for event in data["events"]:
        assert event["action"] == "LOGIN_FAILED"
        assert "actor" in event and "timestamp" in event


def test_audit_events_limit_clamped():
    resp = client.get("/api/audit/events", params={"limit": 999999})
    assert resp.status_code == 200
    assert resp.json()["limit"] == 1000


def test_audit_export_jsonl_and_csv():
    resp = client.get("/api/audit/export")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/x-ndjson")
    assert "attachment" in resp.headers.get("content-disposition", "")
    for line in [row for row in resp.text.splitlines() if row.strip()]:
        json.loads(line)

    resp_csv = client.get("/api/audit/export", params={"format": "csv"})
    assert resp_csv.status_code == 200
    assert resp_csv.headers["content-type"].startswith("text/csv")
    header = resp_csv.text.splitlines()[0]
    assert header.strip() == "event_id,timestamp,actor,action,details"

    resp_bad = client.get("/api/audit/export", params={"format": "xml"})
    assert resp_bad.status_code == 400


def test_siem_export_package_roundtrip():
    resp = client.post("/api/siem/export")
    assert resp.status_code == 200
    data = resp.json()
    assert data["export_id"].startswith("SIEM-")

    package = data["package"]
    assert set(package["sections"].keys()) == {
        "alerts", "traces", "audit_events", "response_evidence"
    }
    assert package["package_sha256"] == data["package_sha256"]

    # Independently recompute the package hash (tamper-evidence contract)
    reclaimable = {k: v for k, v in package.items() if k not in ("package_sha256", "artifact")}
    recomputed = hashlib.sha256(json.dumps(reclaimable, sort_keys=True).encode("utf-8")).hexdigest()
    assert recomputed == package["package_sha256"]

    assert package["counts"]["alerts"] == len(package["sections"]["alerts"])
    assert package["counts"]["audit_events"] == len(package["sections"]["audit_events"])
    assert package["counts"]["evidence_integrity_failures"] == 0
    assert package["artifact"]["retained"] is True

    # Download the retained artifact
    download = client.get(data["download_url"])
    assert download.status_code == 200
    stored = download.json()
    assert stored["export_id"] == data["export_id"]
    assert stored["package_sha256"] == data["package_sha256"]

    # Listed among retained exports
    listing = client.get("/api/siem/exports")
    assert listing.status_code == 200
    assert any(e["export_id"] == data["export_id"] for e in listing.json()["exports"])


def test_siem_export_path_traversal_rejected():
    traversal = client.get("/api/siem/exports/..%2F..%2Fetc%2Fpasswd")
    assert traversal.status_code in (400, 404)
    for bad_id in ["SIEM-evil", "SIEM-20260101-000000-ZZZZZZ"]:
        resp = client.get(f"/api/siem/exports/{bad_id}")
        assert resp.status_code == 400
