"""
CYBER-64: PDF report generation, CI pipeline stage log, and external-target
dynamic analyzer behaviour (surface discovery + honest UNVERIFIABLE results).
"""

import json

import httpx

from reporting.report import normalize_result, render_html
from reporting.pdf_report import render_pdf
from verifier.dynamic_analyzer import DynamicSecurityAnalyzer


SAMPLE_RESULT = {
    "run_id": "RUN-TEST-0001",
    "target_id": "TGT-sample",
    "target_version": "v1.0.0",
    "gate_decision": "HOLD",
    "rationale": "2 unverifiable checks hold the release.",
    "evidence_id": "EVID-TEST-1",
    "anchor_valid": True,
    "findings": [
        {
            "finding_id": "F1",
            "requirement_id": "REQ-AUTH-001",
            "test_id": "TEST-DYN-AUTH-001",
            "status": "PASS",
            "severity": "CRITICAL",
            "reason": "Protected routes enforce authentication.",
            "title": "API Authentication Enforcement",
            "evidence_hash": "ab" * 32,
        },
        {
            "finding_id": "F2",
            "requirement_id": "REQ-UNVERIF-001",
            "test_id": "TEST-UNVERIF-HSM-001",
            "status": "UNVERIFIABLE",
            "severity": "CRITICAL",
            "reason": "HSM attestation unavailable.",
            "title": "HSM Key Storage",
        },
    ],
}


def test_pdf_report_renders_valid_pdf():
    report = normalize_result(SAMPLE_RESULT)
    pdf_bytes = render_pdf(report)
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 1000
    assert b"RUN-TEST-0001" in pdf_bytes


def test_ci_pipeline_returns_stage_log(tmp_path):
    from ci.pipeline import CIPipelineRunner
    from database.db import DatabaseManager
    from verifier.evidence.vault import CryptographicEvidenceVault
    from verifier.recovery.journal import EventJournal

    runner = CIPipelineRunner(
        target_dir=str(tmp_path / "workspace"),
        db=DatabaseManager(tmp_path / "pipeline.db"),
        vault=CryptographicEvidenceVault(evidence_dir=tmp_path / "evidence"),
        journal=EventJournal(journal_path=tmp_path / "journal.log"),
    )
    (tmp_path / "workspace").mkdir()
    summary = runner.execute_pipeline()

    assert isinstance(summary["log"], list) and summary["log"]
    steps = {entry["step"] for entry in summary["log"]}
    assert "Pipeline Initialised" in steps
    assert "Release Gate" in steps
    assert "Report Export" in steps
    for entry in summary["log"]:
        assert {"timestamp", "step", "status", "details"} <= set(entry.keys())
    assert summary["deployment_status"] in {
        "DEPLOYED_TO_TARGET", "HELD_FOR_REVIEW", "BLOCKED",
    }


class _FakeResponse:
    def __init__(self, status_code=404, headers=None, text=""):
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text

    def json(self):
        return json.loads(self.text) if self.text else {}


def _make_external_analyzer(monkeypatch, responder):
    analyzer = DynamicSecurityAnalyzer("http://example.test")
    monkeypatch.setattr(analyzer, "_probe_safe", responder)
    return analyzer


def test_external_auth_enforcement_unverifiable_when_nothing_discoverable(monkeypatch):
    analyzer = _make_external_analyzer(monkeypatch, lambda *a, **k: _FakeResponse(404))
    finding = analyzer.test_auth_enforcement("RUN-1", "APP", "v1")
    assert finding.status.value == "UNVERIFIABLE"
    assert "could not be confirmed" in finding.reason


def test_external_auth_enforcement_pass_when_challenged(monkeypatch):
    analyzer = _make_external_analyzer(monkeypatch, lambda *a, **k: _FakeResponse(401))
    finding = analyzer.test_auth_enforcement("RUN-1", "APP", "v1")
    assert finding.status.value == "PASS"


def test_external_auth_enforcement_fail_when_exposed(monkeypatch):
    # Sensitive candidate paths exist (unique bodies); each path family's
    # not-found baseline returns 404, so nothing is misread as a soft-404 shell.
    def responder(path, *a, **k):
        if DynamicSecurityAnalyzer._NOT_FOUND_PREFIX in path:
            return _FakeResponse(404, text="not found")
        return _FakeResponse(200, text=f"privileged content served at {path}")

    analyzer = _make_external_analyzer(monkeypatch, responder)
    finding = analyzer.test_auth_enforcement("RUN-1", "APP", "v1")
    assert finding.status.value == "FAIL"
    assert "/admin" in finding.reason


def test_external_rbac_unverifiable_when_no_admin_surface(monkeypatch):
    analyzer = _make_external_analyzer(monkeypatch, lambda *a, **k: _FakeResponse(404))
    finding = analyzer.test_rbac_least_privilege("RUN-1", "APP", "v1")
    assert finding.status.value == "UNVERIFIABLE"


def test_surface_discovery_collects_links_and_manifests(monkeypatch):
    html_page = (
        '<html><body><a href="/dashboard">d</a><a href="/app.js">s</a>'
        '<form action="/login"></form></body></html>'
    )
    routes = {
        "/": _FakeResponse(200, {"content-type": "text/html"}, html_page),
        "/robots.txt": _FakeResponse(200, {}, "User-agent: *\nDisallow: /admin\nAllow: /public\n"),
        "/sitemap.xml": _FakeResponse(404),
        "/openapi.json": _FakeResponse(200, {}, json.dumps({"paths": {"/api/v1/users": {}, "/health": {}}})),
    }
    analyzer = DynamicSecurityAnalyzer("http://example.test")
    monkeypatch.setattr(analyzer, "_probe_safe", lambda path, *a, **k: routes.get(path, _FakeResponse(404)))

    paths = analyzer._discover_surface_paths()
    assert "/dashboard" in paths
    assert "/login" in paths
    assert "/admin" in paths
    assert "/public" in paths
    assert "/api/v1/users" in paths
    assert "/app.js" not in paths  # static asset filtered out
    assert analyzer._discover_surface_paths() is paths  # cached


def test_builtin_analyzer_probes_match_workload_routes(monkeypatch):
    """Regression: built-in branch probes must hit real workload routes.

    The canonical workload lives in app/target_service.py; if its endpoints
    and the analyzer's built-in probes drift apart, a clean workload is
    falsely scored FAIL (HTTP 404) instead of PASS.
    """
    from fastapi.testclient import TestClient

    from app.main import app as workload_app
    from verifier.contracts import VerificationStatus

    monkeypatch.setenv("WORKLOAD_MODE", "clean")
    analyzer = DynamicSecurityAnalyzer(TestClient(workload_app))
    assert analyzer.is_builtin_workload

    traversal = analyzer.test_path_traversal("RUN-1", "APP", "v1")
    assert traversal.status == VerificationStatus.PASS
    assert traversal.observed_result["status_code"] in (400, 403)

    injection = analyzer.test_input_validation("RUN-1", "APP", "v1")
    assert injection.status == VerificationStatus.PASS
    assert injection.observed_result["status_code"] == 422

    # A vulnerable workload must still be detected as FAIL by the same probes
    monkeypatch.setenv("WORKLOAD_MODE", "vulnerable")
    analyzer_vuln = DynamicSecurityAnalyzer(TestClient(workload_app))
    traversal_vuln = analyzer_vuln.test_path_traversal("RUN-1", "APP", "v1")
    assert traversal_vuln.status == VerificationStatus.FAIL
    injection_vuln = analyzer_vuln.test_input_validation("RUN-1", "APP", "v1")
    assert injection_vuln.status == VerificationStatus.FAIL


def test_security_headers_unverifiable_on_challenge_page(monkeypatch):
    analyzer = _make_external_analyzer(monkeypatch, lambda *a, **k: _FakeResponse(403))
    finding = analyzer.test_security_headers("RUN-1", "APP", "v1")
    assert finding.status.value == "UNVERIFIABLE"
    assert "challenge" in finding.reason.lower()


def test_security_headers_pass_with_full_headers(monkeypatch):
    headers = {
        "content-security-policy": "default-src 'self'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "strict-transport-security": "max-age=63072000",
    }
    resp = _FakeResponse(200, headers, "")
    resp.url = httpx.URL("https://example.test/")
    analyzer = _make_external_analyzer(monkeypatch, lambda *a, **k: resp)
    finding = analyzer.test_security_headers("RUN-1", "APP", "v1")
    assert finding.status.value == "PASS"


def test_security_headers_frame_ancestors_case_insensitive(monkeypatch):
    headers = {
        "content-security-policy": "default-src 'self'; Frame-Ancestors 'none'",
        "x-content-type-options": "nosniff",
    }
    resp = _FakeResponse(200, headers, "")
    resp.url = httpx.URL("http://example.test/")  # http -> HSTS not required
    analyzer = _make_external_analyzer(monkeypatch, lambda *a, **k: resp)
    finding = analyzer.test_security_headers("RUN-1", "APP", "v1")
    assert finding.status.value == "PASS"


def test_security_headers_fail_lists_missing(monkeypatch):
    resp = _FakeResponse(200, {"x-content-type-options": "nosniff"}, "")
    resp.url = httpx.URL("https://example.test/")
    analyzer = _make_external_analyzer(monkeypatch, lambda *a, **k: resp)
    finding = analyzer.test_security_headers("RUN-1", "APP", "v1")
    assert finding.status.value == "FAIL"
    for header in ("Content-Security-Policy", "X-Frame-Options", "Strict-Transport-Security"):
        assert header in finding.reason


def test_report_carries_tested_application_url():
    report = normalize_result({**SAMPLE_RESULT, "target_url": "https://chatgpt.com"})
    assert report["target"]["url"] == "https://chatgpt.com"

    pdf_bytes = render_pdf(report)
    assert b"Tested Application" in pdf_bytes
    assert b"https://chatgpt.com" in pdf_bytes

    html_report = render_html(report)
    assert "https://chatgpt.com" in html_report


def test_external_auth_enforcement_public_pages_not_flagged(monkeypatch):
    """Public content pages answering 200 must never count as exposed sensitive routes."""
    root_html = '<html><body><a href="/t/terms">t</a><a href="/new">n</a></body></html>'

    def responder(path, *a, **k):
        if path == "/":
            return _FakeResponse(200, {"content-type": "text/html"}, root_html)
        if DynamicSecurityAnalyzer._NOT_FOUND_PREFIX in path:
            return _FakeResponse(404, text="not found")
        if path in ("/t/terms", "/new"):
            return _FakeResponse(200, text=f"public content {path}")
        return _FakeResponse(404, text="not found")

    analyzer = _make_external_analyzer(monkeypatch, responder)
    finding = analyzer.test_auth_enforcement("RUN-1", "APP", "v1")
    assert finding.status.value == "UNVERIFIABLE"
    assert "public content" in finding.reason


def test_external_auth_enforcement_soft404_shells_excluded(monkeypatch):
    """SPA 200-shells for non-existent routes must not count as exposed."""
    shell = "app shell " + "x" * 5000  # same body for any /api/* path

    def responder(path, *a, **k):
        if path.startswith("/api/"):
            return _FakeResponse(200, text=shell)
        return _FakeResponse(404, text="not found")

    analyzer = _make_external_analyzer(monkeypatch, responder)
    finding = analyzer.test_auth_enforcement("RUN-1", "APP", "v1")
    assert finding.status.value == "UNVERIFIABLE"
    assert "could not be confirmed" in finding.reason


def test_external_auth_enforcement_client_side_gate_counts_as_guarded(monkeypatch):
    gate_page = "<html><body>Sign in with accounts.google.com to continue</body></html>"

    def responder(path, *a, **k):
        if DynamicSecurityAnalyzer._NOT_FOUND_PREFIX in path:
            return _FakeResponse(404, text="not found")
        if path == "/dashboard":
            return _FakeResponse(200, text=gate_page)
        return _FakeResponse(404, text="not found")

    analyzer = _make_external_analyzer(monkeypatch, responder)
    finding = analyzer.test_auth_enforcement("RUN-1", "APP", "v1")
    assert finding.status.value == "PASS"
    assert "login gate" in finding.reason


def _token_mode_responder(mode):
    def responder(path, *a, **k):
        if DynamicSecurityAnalyzer._NOT_FOUND_PREFIX in path:
            return _FakeResponse(404, text="not found")
        auth = (k.get("headers") or {}).get("Authorization", "")
        if mode == "no_challenge":
            return _FakeResponse(200, text="public page " + path)
        if not auth:
            return _FakeResponse(401, text="unauthorized")
        if "forged" in auth:
            if mode == "accept":
                return _FakeResponse(200, text="granted")
            return _FakeResponse(401, text="signature invalid")
        return _FakeResponse(200, text="real user data")

    return responder


def test_external_token_unverifiable_without_challenged_route(monkeypatch):
    analyzer = _make_external_analyzer(monkeypatch, _token_mode_responder("no_challenge"))
    finding = analyzer.test_token_signature("RUN-1", "APP", "v1")
    assert finding.status.value == "UNVERIFIABLE"
    assert "could not be evaluated" in finding.reason


def test_external_token_pass_when_rejected_on_challenged_route(monkeypatch):
    analyzer = _make_external_analyzer(monkeypatch, _token_mode_responder("reject"))
    finding = analyzer.test_token_signature("RUN-1", "APP", "v1")
    assert finding.status.value == "PASS"


def test_external_token_fail_when_accepted_on_challenged_route(monkeypatch):
    analyzer = _make_external_analyzer(monkeypatch, _token_mode_responder("accept"))
    finding = analyzer.test_token_signature("RUN-1", "APP", "v1")
    assert finding.status.value == "FAIL"
    assert "accepted forged bearer token signature" in finding.reason


def test_external_rbac_fail_on_privilege_escalation(monkeypatch):
    """A 200 with content beyond the anonymous baseline IS a role breach."""
    def responder(path, *a, **k):
        if DynamicSecurityAnalyzer._NOT_FOUND_PREFIX in path:
            return _FakeResponse(404, text="not found")
        authed = (k.get("headers") or {}).get("Authorization", "")
        if path == "/api/admin":
            if authed:
                return _FakeResponse(200, text='{"admin": true, "users": ["a", "b"]}')
            return _FakeResponse(401, text="unauthorized")
        return _FakeResponse(404, text="not found")

    analyzer = _make_external_analyzer(monkeypatch, responder)
    finding = analyzer.test_rbac_least_privilege("RUN-1", "APP", "v1")
    assert finding.status.value == "FAIL"
    assert "/api/admin" in finding.reason


def test_external_rbac_public_shell_not_a_breach(monkeypatch):
    """A 200 identical for anonymous and tokened clients is a public shell, not a breach."""
    shell = "shell " + "y" * 4000

    def responder(path, *a, **k):
        if path == "/dashboard":
            return _FakeResponse(200, text=shell)
        return _FakeResponse(404, text="not found")

    analyzer = _make_external_analyzer(monkeypatch, responder)
    finding = analyzer.test_rbac_least_privilege("RUN-1", "APP", "v1")
    assert finding.status.value == "UNVERIFIABLE"
    assert "could not be confirmed" in finding.reason


def test_target_url_normalization_variants():
    normalize = DynamicSecurityAnalyzer._normalize_target_url
    assert normalize("youtube.com") == "https://youtube.com"
    assert normalize("  https://chatgpt.com/  ") == "https://chatgpt.com"
    assert normalize("'http://intranet.corp/app/'") == "http://intranet.corp/app"
    assert normalize("localhost:8001") == "http://localhost:8001"
    assert normalize("127.0.0.1:8001") == "http://127.0.0.1:8001"
    assert normalize("192.168.1.50") == "http://192.168.1.50"
    assert normalize("10.0.0.7:3000") == "http://10.0.0.7:3000"
    assert normalize("myapp.example.com/app") == "https://myapp.example.com/app"


def test_entry_path_split_for_subpath_targets():
    analyzer = DynamicSecurityAnalyzer("https://myapp.example.com/portal")
    assert analyzer.base_origin == "https://myapp.example.com"
    assert analyzer.entry_path == "/portal"
    assert analyzer.target_url == "https://myapp.example.com/portal"


def test_preflight_fingerprints_identified_application(monkeypatch):
    root = _FakeResponse(
        200,
        {"content-type": "text/html; charset=utf-8", "server": "cloudflare"},
        "<html><title>Example Domain</title><body>hi</body></html>",
    )
    root.url = httpx.URL("https://example.test/")

    analyzer = _make_external_analyzer(monkeypatch, lambda *a, **k: root)
    # Network is faked via _probe_safe, so the real-DNS SSRF gate is stubbed too.
    monkeypatch.setattr("verifier.dynamic_analyzer.validate_target_url", lambda *a, **k: None)
    analyzer.ensure_target_ready()
    assert analyzer.target_error is None
    profile = analyzer.target_profile
    assert profile["http_status"] == 200
    assert profile["title"] == "Example Domain"
    assert profile["server"] == "cloudflare"
    assert profile["resolved_url"] == "https://example.test/"
    # Cached: a second call must not re-probe
    analyzer.target_profile["http_status"] = 599
    analyzer.ensure_target_ready()
    assert analyzer.target_profile["http_status"] == 599


def test_preflight_unreachable_short_circuits_all_dynamic_controls(monkeypatch):
    analyzer = _make_external_analyzer(monkeypatch, lambda *a, **k: None)
    monkeypatch.setattr("verifier.dynamic_analyzer.validate_target_url", lambda *a, **k: None)
    analyzer.ensure_target_ready()
    assert analyzer.target_error is not None
    assert "did not respond" in analyzer.target_error

    findings = analyzer.synthesize_unreachable_findings("RUN-U", "APP", "v1")
    assert len(findings) == 7
    assert all(f.status.value == "ERROR" for f in findings)
    assert len({f.requirement_id for f in findings}) == 7
    assert all("Target could not be reached" in f.reason for f in findings)


def test_ssrf_gate_blocks_private_and_metadata_targets():
    for hostile in ("http://169.254.169.254/latest/meta-data", "http://127.0.0.1:9999"):
        analyzer = DynamicSecurityAnalyzer(hostile)
        analyzer.ensure_target_ready()
        assert analyzer.target_error, f"SSRF gate failed to block {hostile}"
        findings = analyzer.synthesize_unreachable_findings("RUN-U", "APP", "v1")
        assert all(f.status.value == "ERROR" for f in findings)


def test_discovery_accepts_same_site_links_rejects_foreign_and_wildcards(monkeypatch):
    html_page = (
        '<html><body>'
        '<a href="https://example.test/features">same origin</a>'
        '<a href="https://www.example.test/pricing">subdomain</a>'
        '<a href="https://accounts.google.com/o/oauth2">foreign</a>'
        '<a href="/relative">rel</a>'
        '</body></html>'
    )
    routes = {
        "/": _FakeResponse(200, {"content-type": "text/html"}, html_page),
        "/robots.txt": _FakeResponse(200, {}, "User-agent: *\nDisallow: /private-area\nDisallow: /*.json$\n"),
        "/sitemap.xml": _FakeResponse(
            200, {},
            "<urlset><url><loc>https://example.test/console</loc></url>"
            "<url><loc>https://other-site.net/hackme</loc></url></urlset>",
        ),
        "/openapi.json": _FakeResponse(404),
    }
    analyzer = DynamicSecurityAnalyzer("http://example.test")
    monkeypatch.setattr(analyzer, "_probe_safe", lambda path, *a, **k: routes.get(path, _FakeResponse(404)))

    paths = analyzer._discover_surface_paths()
    assert "/features" in paths          # same-origin absolute URL
    assert "/pricing" in paths           # subdomain of the target host
    assert "/relative" in paths
    assert "/private-area" in paths      # robots.txt Disallow
    assert "/console" in paths           # same-site sitemap loc
    assert "/hackme" not in paths        # foreign sitemap loc rejected
    assert not any("*" in p for p in paths)  # robots wildcards never become probes
    assert "/o/oauth2" not in paths      # foreign origin link rejected


def test_external_token_revocation_unverifiable_on_challenge(monkeypatch):
    analyzer = _make_external_analyzer(monkeypatch, lambda *a, **k: _FakeResponse(403))
    finding = analyzer.test_token_revocation("RUN-1", "APP", "v1")
    assert finding.status.value == "UNVERIFIABLE"
    assert "could not be evaluated" in finding.reason


def test_external_token_revocation_unverifiable_when_unreachable(monkeypatch):
    analyzer = _make_external_analyzer(monkeypatch, lambda *a, **k: None)
    finding = analyzer.test_token_revocation("RUN-1", "APP", "v1")
    assert finding.status.value == "UNVERIFIABLE"


def test_external_token_revocation_pass_on_clean_document(monkeypatch):
    resp = _FakeResponse(200, {"cache-control": "private, max-age=0"}, "app document")
    analyzer = _make_external_analyzer(monkeypatch, lambda *a, **k: resp)
    finding = analyzer.test_token_revocation("RUN-1", "APP", "v1")
    assert finding.status.value == "PASS"
    assert finding.observed_result["status_code"] == 200


def test_external_probes_honor_entered_entry_path(monkeypatch):
    probed = []

    def responder(path, *a, **k):
        probed.append(path)
        resp = _FakeResponse(200, {"content-type": "text/html"}, "<html><title>t</title></html>")
        resp.url = httpx.URL(f"https://myapp.example.com{path}")
        return resp

    analyzer = _make_external_analyzer(monkeypatch, responder)
    analyzer.target_url = "https://myapp.example.com/portal"
    analyzer.entry_path = "/portal"
    analyzer.test_security_headers("RUN-1", "APP", "v1")
    assert "/portal" in probed
