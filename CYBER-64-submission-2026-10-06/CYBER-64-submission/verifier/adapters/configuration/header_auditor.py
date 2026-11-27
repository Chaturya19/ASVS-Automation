"""
CYBER-64: HTTP Security Header & Cookie Configuration Auditor Adapter
Software Modelling & DevOps Specialization

Audits live service response headers against ASVS requirements:
  - v5.0.0-13.2.1: Defensive response headers (CSP, HSTS, X-Content-Type-Options, X-Frame-Options)
  - v5.0.0-7.2.1: Cookie security attributes (Secure, HttpOnly, SameSite)

Applies SSRF protections and fails closed on network errors.
"""

import time
import httpx
from typing import Dict, Any

from verifier.adapters.base import BaseVerificationAdapter
from verifier.contracts import (
    VerificationResult,
    VerificationStatus,
    VerificationCapability,
    ApplicabilityStatus,
    AdapterState,
    Severity
)
from verifier.security.ssrf import SSRFProtector


class SecurityHeaderAuditorAdapter(BaseVerificationAdapter):
    """
    Production-grade HTTP configuration auditor.
    ASVS Mappings:
      - v5.0.0-13.2.1 (Defensive Response Headers)
      - v5.0.0-7.2.1 (Cookie Security Attributes)
    """

    MANDATORY_HEADERS = {
        "content-security-policy": Severity.HIGH,
        "x-content-type-options": Severity.MEDIUM,
        "x-frame-options": Severity.MEDIUM,
        "strict-transport-security": Severity.HIGH
    }

    def __init__(
        self,
        name: str = "header_auditor_adapter",
        version: str = "1.0.0",
        state: AdapterState = AdapterState.PRODUCTION_VALIDATED,
        ruleset_version: str = "2026.04.01",
        timeout_seconds: float = 5.0
    ):
        super().__init__(name=name, version=version, state=state, ruleset_version=ruleset_version)
        self.timeout_seconds = timeout_seconds

    def execute_verification(
        self,
        asvs_id: str,
        target_context: Dict[str, Any],
        run_id: str
    ) -> VerificationResult:
        start_time = time.time()
        target_id = target_context.get("target_id", "unknown_target")
        target_version = target_context.get("target_version", "1.0.0")
        target_url = target_context.get("target_url")
        allow_local = target_context.get("allow_local", False)
        verify_tls = target_context.get("verify_tls", True)

        if not target_url:
            duration_ms = (time.time() - start_time) * 1000
            return VerificationResult(
                verification_id=f"VERIF-HDR-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-CFG-HDR-01",
                capability=VerificationCapability.AUTOMATED_SUPPORTED,
                applicability=ApplicabilityStatus.PENDING_DETERMINATION,
                status=VerificationStatus.UNVERIFIABLE,
                severity=Severity.LOW,
                policy_mandatory=True,
                adapter_name=self.name,
                adapter_version=self.version,
                adapter_state=self.state,
                ruleset_version=self.ruleset_version,
                execution_status="COMPLETE",
                reason="No target_url specified in target_context. Header auditing requires an active service endpoint.",
                expected_behavior={"target_url_specified": True},
                observed_behavior={"target_url": None},
                duration_ms=duration_ms
            )

        # SSRF check
        is_safe, ssrf_reason, _ = SSRFProtector.validate_url(target_url, allow_local=allow_local)
        if not is_safe:
            duration_ms = (time.time() - start_time) * 1000
            return VerificationResult(
                verification_id=f"VERIF-HDR-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-CFG-HDR-01",
                capability=VerificationCapability.AUTOMATED_SUPPORTED,
                applicability=ApplicabilityStatus.APPLICABLE,
                status=VerificationStatus.ERROR,
                severity=Severity.CRITICAL,
                policy_mandatory=True,
                adapter_name=self.name,
                adapter_version=self.version,
                adapter_state=self.state,
                ruleset_version=self.ruleset_version,
                execution_status="FAILED",
                reason=f"Target URL blocked by SSRF defense: {ssrf_reason}",
                expected_behavior={"target_url_safe": True},
                observed_behavior={"rejection_reason": ssrf_reason},
                duration_ms=duration_ms
            )

        try:
            with httpx.Client(timeout=self.timeout_seconds, verify=verify_tls, follow_redirects=True) as client:
                resp = client.get(target_url)
                headers = {k.lower(): v for k, v in resp.headers.items()}
        except Exception as exc:
            duration_ms = (time.time() - start_time) * 1000
            return VerificationResult(
                verification_id=f"VERIF-HDR-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-CFG-HDR-01",
                capability=VerificationCapability.AUTOMATED_SUPPORTED,
                applicability=ApplicabilityStatus.APPLICABLE,
                status=VerificationStatus.UNVERIFIABLE,
                severity=Severity.HIGH,
                policy_mandatory=True,
                adapter_name=self.name,
                adapter_version=self.version,
                adapter_state=self.state,
                ruleset_version=self.ruleset_version,
                execution_status="FAILED",
                reason=f"Could not connect to target service {target_url} to audit headers: {str(exc)}",
                expected_behavior={"service_accessible": True},
                observed_behavior={"error": str(exc)},
                evidence_data={"error_type": type(exc).__name__},
                duration_ms=duration_ms
            )

        duration_ms = (time.time() - start_time) * 1000

        # Auditing logic
        if asvs_id == "v5.0.0-7.2.1":
            # Cookie audit
            set_cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else [resp.headers.get("set-cookie", "")]
            set_cookies = [c for c in set_cookies if c]

            if not set_cookies:
                return VerificationResult(
                    verification_id=f"VERIF-HDR-{run_id}-{asvs_id}",
                    run_id=run_id,
                    target_id=target_id,
                    target_version=target_version,
                    asvs_id=asvs_id,
                    test_id="TEST-CFG-COOKIE-01",
                    capability=VerificationCapability.AUTOMATED_SUPPORTED,
                    applicability=ApplicabilityStatus.NOT_APPLICABLE,
                    status=VerificationStatus.PASS,
                    severity=Severity.INFO,
                    policy_mandatory=False,
                    adapter_name=self.name,
                    adapter_version=self.version,
                    adapter_state=self.state,
                    ruleset_version=self.ruleset_version,
                    execution_status="COMPLETE",
                    reason="Target service does not issue Set-Cookie headers on inspected endpoint.",
                    expected_behavior={"cookies_secured": True},
                    observed_behavior={"set_cookie_headers": 0},
                    duration_ms=duration_ms
                )

            cookie_violations = []
            for cookie_str in set_cookies:
                cookie_lower = cookie_str.lower()
                flags_missing = []
                if "secure" not in cookie_lower:
                    flags_missing.append("Secure")
                if "httponly" not in cookie_lower:
                    flags_missing.append("HttpOnly")
                if "samesite" not in cookie_lower:
                    flags_missing.append("SameSite")
                if flags_missing:
                    cookie_violations.append({
                        "cookie": cookie_str.split(";")[0],
                        "missing_flags": flags_missing
                    })

            if cookie_violations:
                return VerificationResult(
                    verification_id=f"VERIF-HDR-{run_id}-{asvs_id}",
                    run_id=run_id,
                    target_id=target_id,
                    target_version=target_version,
                    asvs_id=asvs_id,
                    test_id="TEST-CFG-COOKIE-01",
                    capability=VerificationCapability.AUTOMATED_SUPPORTED,
                    applicability=ApplicabilityStatus.APPLICABLE,
                    status=VerificationStatus.FAIL,
                    severity=Severity.HIGH,
                    confidence="CONFIRMED",
                    policy_mandatory=True,
                    adapter_name=self.name,
                    adapter_version=self.version,
                    adapter_state=self.state,
                    ruleset_version=self.ruleset_version,
                    execution_status="COMPLETE",
                    reason=f"Found {len(cookie_violations)} cookie(s) missing mandatory security flags (Secure, HttpOnly, SameSite).",
                    expected_behavior={"flags_present": ["Secure", "HttpOnly", "SameSite"]},
                    observed_behavior={"cookie_violations": cookie_violations},
                    evidence_data={"violations": cookie_violations},
                    duration_ms=duration_ms
                )

            return VerificationResult(
                verification_id=f"VERIF-HDR-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-CFG-COOKIE-01",
                capability=VerificationCapability.AUTOMATED_SUPPORTED,
                applicability=ApplicabilityStatus.APPLICABLE,
                status=VerificationStatus.PASS,
                severity=Severity.INFO,
                confidence="HIGH",
                policy_mandatory=True,
                adapter_name=self.name,
                adapter_version=self.version,
                adapter_state=self.state,
                ruleset_version=self.ruleset_version,
                execution_status="COMPLETE",
                reason=f"All {len(set_cookies)} issued cookie(s) configure Secure, HttpOnly, and SameSite attributes correctly.",
                expected_behavior={"flags_present": ["Secure", "HttpOnly", "SameSite"]},
                observed_behavior={"compliant_cookies": len(set_cookies)},
                duration_ms=duration_ms
            )

        # Default: Security Headers audit (v5.0.0-13.2.1)
        missing_headers = []
        observed_headers = {}

        for header_name, severity in self.MANDATORY_HEADERS.items():
            # For HSTS, only mandatory if https
            if header_name == "strict-transport-security" and not target_url.startswith("https://"):
                continue
            if header_name in headers:
                observed_headers[header_name] = headers[header_name]
            else:
                missing_headers.append(header_name)

        if missing_headers:
            return VerificationResult(
                verification_id=f"VERIF-HDR-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-CFG-HDR-01",
                capability=VerificationCapability.AUTOMATED_SUPPORTED,
                applicability=ApplicabilityStatus.APPLICABLE,
                status=VerificationStatus.FAIL,
                severity=Severity.HIGH,
                confidence="CONFIRMED",
                policy_mandatory=True,
                adapter_name=self.name,
                adapter_version=self.version,
                adapter_state=self.state,
                ruleset_version=self.ruleset_version,
                execution_status="COMPLETE",
                reason=f"Target service missing {len(missing_headers)} essential security response header(s): {', '.join(missing_headers)}.",
                expected_behavior={"mandatory_headers_present": list(self.MANDATORY_HEADERS.keys())},
                observed_behavior={"missing_headers": missing_headers, "present_headers": list(observed_headers.keys())},
                evidence_data={"missing": missing_headers, "observed": observed_headers},
                duration_ms=duration_ms
            )

        return VerificationResult(
            verification_id=f"VERIF-HDR-{run_id}-{asvs_id}",
            run_id=run_id,
            target_id=target_id,
            target_version=target_version,
            asvs_id=asvs_id,
            test_id="TEST-CFG-HDR-01",
            capability=VerificationCapability.AUTOMATED_SUPPORTED,
            applicability=ApplicabilityStatus.APPLICABLE,
            status=VerificationStatus.PASS,
            severity=Severity.INFO,
            confidence="HIGH",
            policy_mandatory=True,
            adapter_name=self.name,
            adapter_version=self.version,
            adapter_state=self.state,
            ruleset_version=self.ruleset_version,
            execution_status="COMPLETE",
            reason="All required defensive security headers are configured and active on target service.",
            expected_behavior={"mandatory_headers_present": list(self.MANDATORY_HEADERS.keys())},
            observed_behavior={"verified_headers": observed_headers},
            evidence_data={"headers": observed_headers},
            duration_ms=duration_ms
        )
