import json
from reporting.report import normalize_result, render_html, export_report


def test_normalize_report_counts_and_flags_noncanonical_mapping():
    source = {
        "run_id": "RUN-TEST",
        "gate_decision": "BLOCK",
        "findings": [
            {"requirement_id": "REQ-AUTH-1", "status": "PASS", "expected": 401, "observed": 403, "evidence_data": {}},
            {"asvs_id": "v5.0.0-1.1.1", "status": "FAIL", "evidence_data": {"response_status": 403}},
            {"asvs_id": "v5.0.0-1.1.2", "status": "UNVERIFIABLE", "reason": "Human review required"},
        ],
    }
    report = normalize_result(source)
    assert report["total_findings"] == 3
    assert report["counts"]["PASS"] == 1
    assert report["counts"]["FAIL"] == 1
    assert report["counts"]["UNVERIFIABLE"] == 1
    assert report["findings"][0]["asvs_id"] is None
    assert "consistency_warning" in report["findings"][0]
    assert "evidence_warning" in report["findings"][0]
    assert len(report["integrity"]["sha256"]) == 64
    assert report["integrity"]["signature_verified"] is False


def test_html_escapes_untrusted_fields():
    report = normalize_result({"run_id": "<script>alert(1)</script>", "findings": [{"requirement_id": "x", "status": "FAIL", "reason": "<img src=x onerror=alert(1)>"}]})
    html = render_html(report)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "&lt;img" in html


def test_export_report_writes_json_and_html(tmp_path):
    source = tmp_path / "input.json"
    source.write_text(json.dumps({"run_id": "RUN-X", "gate_decision": "HOLD", "findings": []}), encoding="utf-8")
    json_path, html_path = export_report(source, tmp_path / "out")
    assert json_path.exists() and html_path.exists()
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["run_id"] == "RUN-X"
    assert "CYBER-64 Verification Report" in html_path.read_text(encoding="utf-8")


def test_pipeline_report_helper_emits_all_formats(tmp_path):
    from ci.pipeline import export_report_from_data
    json_path, html_path, pdf_path = export_report_from_data(
        {"run_id": "RUN-INTEGRATION", "target_id": "TARGET-1", "gate_decision": "HOLD", "findings": []},
        tmp_path,
        "RUN-INTEGRATION",
    )
    assert json_path.exists()
    assert html_path.exists()
    assert pdf_path.exists()
    assert pdf_path.read_bytes().startswith(b"%PDF")
    assert json.loads(json_path.read_text(encoding="utf-8"))["gate_decision"] == "HOLD"
