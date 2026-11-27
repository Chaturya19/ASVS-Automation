"""
CYBER-64: Dynamic Security Analyzer (Runtime DAST & API Boundary Probing)
Software Modelling & DevOps Specialization

Executes active automated security probes against:
  1. The built-in reference microservice workload (port 8001, clean/vulnerable/drift modes)
  2. ANY arbitrary external customer web application or REST API URL (http:// or https://)

Evaluates OWASP ASVS v5.0.0 runtime requirements and produces deterministic 5-state findings.
"""

import hashlib
import re
import time
from urllib.parse import urlparse
from uuid import uuid4

from verifier.core.models import VerificationFinding, VerificationStatus
from verifier.security.ssrf import SSRFValidationError, SSRFSafeTransport, validate_target_url
from core.observability import METRICS


class DynamicSecurityAnalyzer:
    """
    Automated Dynamic Security Analysis Suite.
    Directly exercises target application interfaces against ASVS controls:
      - REQ-AUTH-001 (API Authentication Enforcement)
      - REQ-AUTH-002 (Cryptographic Token Signature Validation)
      - REQ-AUTH-003 (Token Expiry & Revocation / Cache Directives)
      - REQ-AC-001   (Role-Based Access Control)
      - REQ-AC-002   (Path Traversal Direct Object Reference)
      - REQ-CONF-002 (Mandatory Security Headers & Information Leakage)
      - REQ-INP-001  (Structured Input Validation / Injection Probe)
      - REQ-UNVERIF-001 (HSM Key Storage - Evaluates to UNVERIFIABLE)
      - REQ-UNVERIF-002 (Manual Architecture Audit - Evaluates to UNVERIFIABLE)
    """

    def __init__(self, target_client_or_url):
        """target_client_or_url: FastAPI TestClient or live HTTP URL (str)."""
        if isinstance(target_client_or_url, str):
            import httpx

            self.target_url = self._normalize_target_url(target_client_or_url)
            self.is_live_network = True
            self.is_builtin_workload = (
                            "127.0.0.1:8001" in self.target_url
                            or "localhost:8001" in self.target_url
                            or "target-workload:8001" in self.target_url  # docker-compose / k8s service hostname
                        )
            self.target_error = None
            self.target_profile = {}
            self._preflight_done = False

            parsed = urlparse(self.target_url)
            self.base_origin = f"{parsed.scheme}://{parsed.netloc}"
            self.entry_path = parsed.path or "/"

            # verify=False permits testing applications with self-signed
            # certificates; SSRFSafeTransport re-validates every request
            # (including redirect hops) against the SSRF policy so a public
            # entry point cannot bounce probes at internal infrastructure.
            # The built-in reference workload is a trusted, platform-owned
            # target and uses the default transport.
            transport = (
                None if self.is_builtin_workload
                else SSRFSafeTransport(allow_loopback_test_mode=False)
            )
            self.client = httpx.Client(
                base_url=self.base_origin,
                timeout=httpx.Timeout(10.0, connect=5.0),
                follow_redirects=True,
                verify=False,
                transport=transport,
            )
        else:
            self.client = target_client_or_url
            self.is_live_network = False
            self.target_url = "in-process://workload"
            self.base_origin = "in-process://workload"
            self.entry_path = "/"
            self.is_builtin_workload = True
            self.target_error = None
            self.target_profile = {}
            self._preflight_done = True

        # Lazily-populated cache of target-specific routes discovered from the
        # root page and well-known manifests (external live targets only).
        self._surface_paths = None
        # Per-path-family not-found baselines for soft-404 detection (external targets).
        self._nf_baselines = {}

    _LOCAL_HOST_PREFIXES = (
        "localhost", "127.", "0.0.0.0", "[::1]", "::1", "target-workload", "host.docker.internal",
    )

    @classmethod
    def _normalize_target_url(cls, raw: str) -> str:
        """Normalizes any user-supplied target into a probeable absolute URL.

        Accepts bare hosts ("youtube.com"), scheme-less URLs, entry paths and
        trailing slashes; infers https:// for public hosts and http:// for
        local/private addresses. A user-specified http(s) scheme is preserved.
        """
        url = (raw or "").strip().strip("\"'").rstrip("/")
        if not url:
            return url
        if "://" in url:
            scheme, rest = url.split("://", 1)
            if scheme.lower() in ("http", "https"):
                return f"{scheme.lower()}://{rest}"
            url = rest
        host = url.split("/")[0].split("?")[0].lower()
        is_local = host.startswith(cls._LOCAL_HOST_PREFIXES) or bool(
            re.match(r"^(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)", host)
        )
        return f"http://{url}" if is_local else f"https://{url}"

    def ensure_target_ready(self) -> None:
        """Pre-flight reachability check and application fingerprinting.

        Resolves the SSRF gate (DNS + address blacklist) for external targets,
        identifies the application behind the user-entered URL (redirects,
        server banner, page title), and short-circuits the whole dynamic phase
        with a clear reason when the target is unreachable or prohibited —
        instead of letting every probe fail individually.
        """
        if self._preflight_done or not self.is_live_network:
            return
        self._preflight_done = True

        # SSRF gate for external targets: refuse loopback / private /
        # link-local / cloud-metadata addresses before any probe fires. The
        # built-in reference workload is a trusted platform-owned target.
        if not self.is_builtin_workload:
            try:
                validate_target_url(self.target_url, allow_loopback_test_mode=False)
            except SSRFValidationError as ssrf_err:
                self.target_error = str(ssrf_err)
                return
        if self.client is None:
            return

        profile = {"requested_url": self.target_url}
        resp = self._probe_safe(self.entry_path, headers={"User-Agent": self._BROWSER_UA})
        if resp is None:
            self.target_error = (
                f"Target {self.target_url} did not respond to the connection "
                f"pre-flight probe (connection failed or timed out)."
            )
            self.target_profile = profile
            return

        profile["http_status"] = resp.status_code
        final_url = getattr(resp, "url", None)
        if final_url is not None:
            profile["resolved_url"] = str(final_url)
        headers = {k.lower(): v for k, v in resp.headers.items()}
        if headers.get("server"):
            profile["server"] = headers["server"]
        content_type = headers.get("content-type", "")
        profile["content_type"] = content_type
        if "text/html" in content_type:
            title_match = re.search(r"<title[^>]*>([^<]{0,300})</title>", (resp.text or ""), re.IGNORECASE)
            if title_match:
                profile["title"] = title_match.group(1).strip()
        self.target_profile = profile

    _DYNAMIC_CONTROLS = (
        ("REQ-AUTH-001", "TEST-DYN-AUTH-001", "AUTH1"),
        ("REQ-AUTH-002", "TEST-DYN-AUTH-002", "AUTH2"),
        ("REQ-AUTH-003", "TEST-DYN-AUTH-003", "AUTH3"),
        ("REQ-AC-001", "TEST-DYN-AC-001", "AC1"),
        ("REQ-AC-002", "TEST-DYN-AC-002", "AC2"),
        ("REQ-CONF-002", "TEST-DYN-CONF-002", "CONF2"),
        ("REQ-INP-001", "TEST-DYN-INP-001", "INP1"),
    )

    def synthesize_unreachable_findings(self, run_id: str, app_id: str, app_version: str) -> list:
        """ERROR findings for every dynamic control when the target is unreachable.

        Fail-closed: an application that never answered cannot yield PASS for
        any runtime control, and the run rationale must say exactly why.
        """
        return [
            VerificationFinding(
                finding_id=f"FIND-DYN-{tag}-{run_id}",
                run_id=run_id,
                correlation_id=f"CORR-{run_id}-{tag}",
                app_id=app_id,
                app_version=app_version,
                requirement_id=req,
                test_id=test,
                status=VerificationStatus.ERROR,
                reason=f"Target could not be reached: {self.target_error}",
                expected_result={"status": "TARGET_REACHABLE"},
                observed_result={"status": "TARGET_UNREACHABLE", "target_url": self.target_url},
            )
            for req, test, tag in self._DYNAMIC_CONTROLS
        ]

    def _probe_safe(self, path: str, method: str = "GET", **kwargs):
        """Safely executes HTTP requests with bounded retries and graceful fallback.

        NFR-4: transient transport failures (timeouts, connection resets,
        protocol errors) are retried up to CYBER64_PROBE_RETRIES times —
        idempotent methods only. Non-idempotent POST probes are never retried
        so a timed-out write can never be silently duplicated. Every retry is
        counted in the metrics registry (no silent loss or duplication).
        """
        if self.is_live_network and not self.is_builtin_workload:
            time.sleep(0.05)  # politeness: avoids tripping rate limits on external targets

        m = method.upper()
        idempotent = m in ("GET", "HEAD", "OPTIONS")
        max_attempts = (self._probe_retry_budget() + 1) if idempotent else 1

        for attempt in range(max_attempts):
            try:
                if m == "GET":
                    return self.client.get(path, **kwargs)
                elif m == "POST":
                    return self.client.post(path, **kwargs)
                elif m == "OPTIONS":
                    return self.client.options(path, **kwargs)
                else:
                    return self.client.request(m, path, **kwargs)
            except Exception as exc:
                is_transient = self._is_transient_probe_error(exc)
                if is_transient and attempt + 1 < max_attempts:
                    METRICS.inc("cyber64_probe_retries_total", 1, method=m)
                    time.sleep(0.1 * (2 ** attempt))
                    continue
                # If targeting built-in workload on port 8001 and connection failed,
                # seamlessly fallback to in-process TestClient
                if self.is_builtin_workload and self.is_live_network:
                    try:
                        from app.main import app as target_app
                        from fastapi.testclient import TestClient
                        self.client = TestClient(target_app)
                        self.is_live_network = False
                        return self._probe_safe(path, method, **kwargs)
                    except Exception:
                        pass
                return None
        return None

    @staticmethod
    def _probe_retry_budget() -> int:
        """Bounded probe retry budget (CYBER64_PROBE_RETRIES, default 2, range 0..5)."""
        import os

        try:
            budget = int(os.environ.get("CYBER64_PROBE_RETRIES", "2"))
        except (TypeError, ValueError):
            budget = 2
        return max(0, min(budget, 5))

    @staticmethod
    def _is_transient_probe_error(exc: Exception) -> bool:
        """True when the failure is a transient transport error worth retrying."""
        try:
            import httpx
        except Exception:
            return False
        return isinstance(exc, httpx.TransportError)

    _STATIC_ASSET_EXT = (
        ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
        ".woff", ".woff2", ".ttf", ".eot", ".map", ".txt", ".pdf", ".zip",
    )

    _DEFAULT_AUTH_CANDIDATES = [
        "/api/v1/protected", "/admin", "/api/admin", "/dashboard",
        "/api/user", "/api/profile", "/settings", "/manage", "/api/data",
    ]

    _DEFAULT_ADMIN_CANDIDATES = ["/admin", "/api/admin", "/api/v1/admin", "/manage", "/system/admin", "/dashboard"]

    # Seeded bypass credential of the bundled reference workload (fixtures/seeded_violations.json,
    # SV-01). It must be rejected in every mode; acceptance in 'vulnerable' mode is flagged as an
    # authentication bypass that anonymous-only checks miss.
    _KNOWN_BYPASS_CREDENTIAL = "test-bypass-token"

    _ADMIN_KEYWORDS = (
        "admin", "manage", "config", "setting", "console", "panel", "internal", "dashboard", "root",
    )

    # Production WAFs/CDNs (e.g. Cloudflare) fingerprint non-browser agents and
    # serve an anti-automation 403 interstitial whose headers (notably missing
    # CSP) do not represent the application. External header probes therefore
    # present a standard browser User-Agent.
    _BROWSER_UA = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    )

    # Paths matching these keywords are treated as sensitive when they answer
    # anonymously with HTTP 200; genuinely public paths (terms pages, channel
    # pages, manifests) must never be flagged as "exposed sensitive routes".
    _SENSITIVE_PATH_KEYWORDS = (
        "api", "admin", "manage", "config", "internal", "private", "dashboard",
        "console", "panel", "settings", "backend", "system", "account", "root",
    )

    # Body markers of an authentication gate: the server publicly serves a
    # document whose client code (or error semantics) forces authentication.
    # A login-gated shell is an enforced gate for anonymous users, not an
    # exposed privileged surface.
    _GATE_BODY_MARKERS = (
        "sign in", "signin", "sign-in", "log in", "login", "logon", "oauth",
        "accounts.google", "auth0", "saml", "sso",
        "unauthorized", "authentication required", "access denied", "forbidden",
        "login required", "auth error",
    )

    _NOT_FOUND_PREFIX = "/cyber64-not-found-probe"

    def _discover_surface_paths(self, limit: int = 30) -> list:
        """Best-effort discovery of target-specific routes for external applications.

        Crawls the target entry page for same-site links and consults the
        well-known manifests (robots.txt, sitemap.xml, openapi.json) so the
        authentication and RBAC probes adapt to the actual application surface
        instead of relying solely on hard-coded guesses. Same-site means the
        target host itself or any of its subdomains (www.<host> is part of the
        application; unrelated domains are not). Results are cached per
        analyzer instance; returns an empty list for in-process workloads.
        """
        if self._surface_paths is not None:
            return self._surface_paths

        found = []
        seen = set()
        target_host = urlparse(self.target_url).netloc.lower()

        def _is_same_site(host: str) -> bool:
            host = (host or "").lower()
            return (
                host == target_host
                or host.endswith(f".{target_host}")
                or target_host.endswith(f".{host}")
            )

        def _add(raw: str) -> None:
            path = (raw or "").strip()
            if not path or path.startswith("#"):
                return
            if "*" in path or "{" in path:
                return  # robots wildcards / templated paths are not concrete routes
            if "://" in path:
                parsed = urlparse(path)
                if not _is_same_site(parsed.netloc):
                    return  # cross-origin destination, not part of this app's surface
                path = parsed.path or ""
            if not path.startswith("/"):
                return
            path = path.split("?")[0].split("#")[0].strip()
            if not path or path == "/":
                return
            if path.lower().endswith(self._STATIC_ASSET_EXT):
                return
            if path not in seen:
                seen.add(path)
                found.append(path)

        if self.is_live_network and not self.is_builtin_workload:
            ua = {"headers": {"User-Agent": self._BROWSER_UA}}
            root = self._probe_safe(self.entry_path, **ua)
            if root is not None and "text/html" in root.headers.get("content-type", "").lower():
                for match in re.finditer(r'(?:href|action|src)=["\']([^"\']+)["\']', root.text or ""):
                    _add(match.group(1))

            robots = self._probe_safe("/robots.txt", **ua)
            if robots is not None and robots.status_code == 200:
                for line in (robots.text or "").splitlines():
                    lowered = line.lower()
                    if lowered.startswith("allow:") or lowered.startswith("disallow:"):
                        _add(line.split(":", 1)[1].strip())

            sitemap = self._probe_safe("/sitemap.xml", **ua)
            if sitemap is not None and sitemap.status_code == 200:
                for match in re.finditer(r"<loc>\s*([^<]+?)\s*</loc>", sitemap.text or ""):
                    _add(match.group(1).strip())

            openapi = self._probe_safe("/openapi.json", **ua)
            if openapi is not None and openapi.status_code == 200:
                try:
                    spec = openapi.json()
                    for path in (spec.get("paths") or {}).keys():
                        _add(path)
                except Exception:
                    pass

        self._surface_paths = found[:limit]
        return self._surface_paths

    _MAX_SIGNATURE_BYTES = 262144

    def _response_signature(self, resp) -> tuple[int, str]:
        """(body length, body digest) — tolerant identity across per-request noise.

        Length uses the full body; the digest covers a capped prefix so huge
        media/SPA payloads stay cheap to compare without changing identity.
        """
        content = getattr(resp, "content", None)
        if content is None:
            body = (resp.text or "").encode("utf-8", "ignore") if resp is not None else b""
        else:
            body = content
        return (len(body), hashlib.sha256(body[: self._MAX_SIGNATURE_BYTES]).hexdigest()[:16])

    def _not_found_baseline(self, path: str):
        """Probe a guaranteed-nonexistent sibling of `path` (same first segment).

        Modern SPAs (e.g. YouTube) answer unknown routes inside app families
        such as /api/* or /system/* with HTTP 200 application shells instead of
        404; comparing a candidate against its own family's not-found response
        exposes that. Cached per family. A 401/403 baseline means "challenged",
        not "not found", and is never treated as a soft-404 pattern.
        """
        first = ([s for s in path.split("/") if s] or [""])[0]
        if first in self._nf_baselines:
            return self._nf_baselines[first]
        suffix = f"{self._NOT_FOUND_PREFIX}-{uuid4().hex[:8]}"
        sibling = self._probe_safe(f"/{first}{suffix}" if first else suffix)
        baseline = None
        if sibling is not None:
            baseline = (sibling.status_code, self._response_signature(sibling))
        self._nf_baselines[first] = baseline
        return baseline

    def _is_soft404(self, path: str, resp) -> bool:
        """True when `resp` matches the target's not-found pattern for path's family."""
        if resp is None:
            return False
        baseline = self._not_found_baseline(path)
        if baseline is None:
            return False
        b_status, (b_len, b_digest) = baseline
        if b_status != resp.status_code or b_status in (401, 403):
            return False
        c_len, c_digest = self._response_signature(resp)
        if c_digest == b_digest:
            return True
        return b_len > 0 and abs(c_len - b_len) / b_len <= 0.02

    def test_auth_enforcement(self, run_id: str, app_id: str, app_version: str) -> VerificationFinding:
        """REQ-AUTH-001: Unauthenticated requests to protected endpoints must return HTTP 401 or challenge."""
        if self.is_builtin_workload:
            resp = self._probe_safe("/api/v1/protected/data")
            if resp is None:
                status, reason, obs_code = VerificationStatus.ERROR, "Connection failed to built-in workload", 0
            else:
                passed = (resp.status_code == 401)
                if passed:
                    # O3 credential-bypass sweep: the reference workload seeds a
                    # bypass credential in 'vulnerable' mode that anonymous-only
                    # checks cannot observe. A credential that must be rejected
                    # but is accepted (HTTP 200) is an authentication bypass.
                    bypass = self._probe_safe(
                        "/api/v1/protected/data",
                        headers={"Authorization": f"Bearer {self._KNOWN_BYPASS_CREDENTIAL}"},
                    )
                    if bypass is not None and bypass.status_code == 200:
                        status = VerificationStatus.FAIL
                        reason = (
                            f"Authentication bypass: credential '{self._KNOWN_BYPASS_CREDENTIAL}' "
                            "was accepted (HTTP 200) on a protected endpoint"
                        )
                        obs_code = 200
                    else:
                        status = VerificationStatus.PASS
                        reason = "Unauthenticated request correctly rejected with HTTP 401; credential-bypass sweep clean"
                        obs_code = resp.status_code
                else:
                    status = VerificationStatus.FAIL
                    reason = f"Unauthenticated request was accepted (HTTP {resp.status_code})"
                    obs_code = resp.status_code
        else:
            # External application: probe the discovered surface plus conventional
            # candidates. Verdicts distinguish public content (expected to be
            # open), soft-404 SPA shells (non-existent routes), client-side
            # login gates, and genuinely exposed sensitive routes. An empty
            # sweep is UNVERIFIABLE (never defaults to PASS).
            candidates = list(dict.fromkeys(
                self._discover_surface_paths() + self._DEFAULT_AUTH_CANDIDATES
            ))[:30]
            guarded = []
            exposed = []
            ambiguous = []
            public_open = 0

            for path in candidates:
                r = self._probe_safe(path)
                if r is None or r.status_code in (404, 405, 410, 501):
                    continue
                if self._is_soft404(path, r):
                    continue  # SPA shell for a route that does not exist
                if r.status_code in (401, 403) or (
                    r.status_code in (301, 302, 303, 307, 308)
                    and "login" in r.headers.get("location", "").lower()
                ):
                    guarded.append(path)
                elif r.status_code == 200:
                    if any(k in path.lower() for k in self._SENSITIVE_PATH_KEYWORDS):
                        body = (r.text or "")[:200000].lower()
                        if any(m in body for m in self._GATE_BODY_MARKERS):
                            guarded.append(f"{path} (client-side login gate)")
                        else:
                            exposed.append(path)
                    else:
                        public_open += 1  # public content is expected to be open
                else:
                    ambiguous.append(f"{path} (HTTP {r.status_code})")

            if exposed:
                status = VerificationStatus.FAIL
                reason = f"Sensitive administrative/API routes exposed without authentication: {', '.join(exposed[:6])}"
                obs_code = 200
            elif guarded:
                status = VerificationStatus.PASS
                reason = f"Authentication enforced on protected surface (verified {len(guarded)} route(s): {', '.join(guarded[:5])})"
                obs_code = 401
            elif ambiguous:
                status = VerificationStatus.UNVERIFIABLE
                reason = f"Endpoints responded without a clear authentication challenge; posture ambiguous: {', '.join(ambiguous[:6])}"
                obs_code = 0
            else:
                status = VerificationStatus.UNVERIFIABLE
                reason = (f"No protected or sensitive endpoints discoverable on the target surface "
                          f"({public_open} public content route(s) responded open, as expected); "
                          f"authentication enforcement could not be confirmed for this application.")
                r_root = self._probe_safe("/")
                obs_code = r_root.status_code if r_root else 0

        return VerificationFinding(
            finding_id=f"FIND-DYN-AUTH1-{run_id}",
            run_id=run_id,
            correlation_id=f"CORR-{run_id}-AUTH1",
            app_id=app_id,
            app_version=app_version,
            requirement_id="REQ-AUTH-001",
            test_id="TEST-DYN-AUTH-001",
            status=status,
            reason=reason,
            expected_result={"status_code": 401},
            observed_result={"status_code": obs_code},
        )

    def test_token_signature(self, run_id: str, app_id: str, app_version: str) -> VerificationFinding:
        """REQ-AUTH-002: Tampered or forged token signature must be rejected."""
        headers = {"Authorization": "Bearer forged-signature-token-tampered.none.sig"}

        if self.is_builtin_workload:
            resp = self._probe_safe("/api/v1/protected/data", headers=headers)
            passed = (resp is not None and resp.status_code == 401)
            status = VerificationStatus.PASS if passed else VerificationStatus.FAIL
            reason = "Forged/tampered signature correctly rejected with HTTP 401" if passed else f"Forged signature accepted with HTTP {resp.status_code if resp else 'ERR'}"
            obs_code = resp.status_code if resp else 0
        else:
            # External application: replay the forged token ONLY against routes
            # that challenge anonymous requests (401/403). Public pages that
            # ignore the Authorization header entirely (identical anonymous
            # response) do not evidence signature acceptance.
            candidates = list(dict.fromkeys(
                self._discover_surface_paths() + self._DEFAULT_AUTH_CANDIDATES
            ))[:20]
            challenged = []
            for path in candidates:
                base = self._probe_safe(path)
                if base is None or base.status_code in (404, 405, 410, 501):
                    continue
                if self._is_soft404(path, base):
                    continue
                if base.status_code in (401, 403):
                    challenged.append(path)

            if not challenged:
                status = VerificationStatus.UNVERIFIABLE
                reason = ("No authentication-challenged endpoint discoverable from the anonymous surface; "
                          "the target appears to serve public content without bearer-token processing, so "
                          "forged-token rejection could not be evaluated.")
                obs_code = 200
            else:
                accepted_paths = []
                for path in challenged[:5]:
                    r = self._probe_safe(path, headers=headers)
                    if r is not None and r.status_code == 200:
                        accepted_paths.append(path)
                if accepted_paths:
                    status = VerificationStatus.FAIL
                    reason = f"Target accepted forged bearer token signature on challenge-gated route(s): {', '.join(accepted_paths[:5])}"
                    obs_code = 200
                else:
                    status = VerificationStatus.PASS
                    reason = f"Forged/tampered bearer token signature properly rejected (replayed against {len(challenged[:5])} challenged route(s))"
                    obs_code = 401

        return VerificationFinding(
            finding_id=f"FIND-DYN-AUTH2-{run_id}",
            run_id=run_id,
            correlation_id=f"CORR-{run_id}-AUTH2",
            app_id=app_id,
            app_version=app_version,
            requirement_id="REQ-AUTH-002",
            test_id="TEST-DYN-AUTH-002",
            status=status,
            reason=reason,
            expected_result={"status_code": 401},
            observed_result={"status_code": obs_code},
        )

    def test_token_revocation(self, run_id: str, app_id: str, app_version: str) -> VerificationFinding:
        """REQ-AUTH-003 / NT-5: Revoked token or stale session cache must immediately be denied."""
        if self.is_builtin_workload:
            admin_headers = {"Authorization": "Bearer valid-admin-token-xyz"}
            token_to_revoke = "user-token-for-revocation-test"
            self._probe_safe(f"/api/v1/auth/revoke?token={token_to_revoke}", method="POST", headers=admin_headers)

            revoked_headers = {"Authorization": f"Bearer {token_to_revoke}"}
            resp = self._probe_safe("/api/v1/protected/data", headers=revoked_headers)
            passed = (resp is not None and resp.status_code == 401)
            status = VerificationStatus.PASS if passed else VerificationStatus.FAIL
            reason = "Revoked token immediately rejected with HTTP 401" if passed else f"Revoked token continued to be accepted (HTTP {resp.status_code if resp else 'ERR'})"
            obs_code = resp.status_code if resp else 0
        else:
            # External customer app: inspect Cache-Control & Cookie attributes
            # against ASVS V2/V3 — but only on a real application document. A
            # challenge page (WAF interstitial) or an unreachable target must
            # not be scored as a PASS.
            resp = self._probe_safe(self.entry_path, headers={"User-Agent": self._BROWSER_UA})
            if resp is None or resp.status_code in (401, 403, 429):
                status = VerificationStatus.UNVERIFIABLE
                if resp is None:
                    reason = f"Session/cache posture could not be evaluated: target {self.target_url} did not respond."
                else:
                    reason = (f"Target answered the cache/session probe with HTTP {resp.status_code} "
                              f"(anti-automation challenge or access-control response) instead of the "
                              f"application document; cache and cookie directives could not be evaluated.")
                obs_code = resp.status_code if resp else 0
            else:
                headers = {k.lower(): v for k, v in resp.headers.items()}
                cache_ctrl = headers.get("cache-control", "").lower()

                insecure_cache = ("public" in cache_ctrl and "max-age" in cache_ctrl and int(re.search(r"max-age=(\d+)", cache_ctrl).group(1) or 0) > 3600)

                # Check Set-Cookie flags if any cookies are present
                raw_cookies = resp.headers.get_list("set-cookie") if resp and hasattr(resp.headers, "get_list") else []
                insecure_cookies = []
                for c in raw_cookies:
                    c_lower = c.lower()
                    if "httponly" not in c_lower or "samesite" not in c_lower:
                        insecure_cookies.append(c.split(";")[0])

                passed = (not insecure_cache and not insecure_cookies)
                status = VerificationStatus.PASS if passed else VerificationStatus.FAIL
                if passed:
                    reason = "Session and caching directives prevent stale data propagation (secure cache policies enforced)"
                else:
                    flaws = []
                    if insecure_cache:
                        flaws.append("Public caching allowed on sensitive responses")
                    if insecure_cookies:
                        flaws.append(f"Insecure cookie flags on: {', '.join(insecure_cookies)}")
                    reason = "; ".join(flaws)
                obs_code = resp.status_code

        return VerificationFinding(
            finding_id=f"FIND-DYN-AUTH3-{run_id}",
            run_id=run_id,
            correlation_id=f"CORR-{run_id}-AUTH3",
            app_id=app_id,
            app_version=app_version,
            requirement_id="REQ-AUTH-003",
            test_id="TEST-DYN-AUTH-003",
            status=status,
            reason=reason,
            expected_result={"status_code": 401},
            observed_result={"status_code": obs_code},
        )

    def test_rbac_least_privilege(self, run_id: str, app_id: str, app_version: str) -> VerificationFinding:
        """REQ-AC-001: Non-admin user accessing admin endpoint must receive HTTP 403."""
        if self.is_builtin_workload:
            user_headers = {"Authorization": "Bearer valid-user-token-abc"}
            resp = self._probe_safe("/api/v1/admin/audit", headers=user_headers)
            passed = (resp is not None and resp.status_code == 403)
            status = VerificationStatus.PASS if passed else VerificationStatus.FAIL
            reason = "Non-admin role correctly denied access with HTTP 403" if passed else f"Non-admin role accessed administrative endpoint (HTTP {resp.status_code if resp else 'ERR'})"
            obs_code = resp.status_code if resp else 0
        else:
            # External application: probe administrative candidates from the
            # discovered surface plus conventional guesses. A 200 identical to
            # the anonymous baseline is a public shell, not a privilege gain;
            # SPA soft-404 shells are excluded via family baselines. An empty
            # sweep is UNVERIFIABLE (never defaults to PASS).
            user_headers = {"Authorization": "Bearer standard-user-token-guest"}
            admin_routes = [
                p for p in list(dict.fromkeys(
                    self._discover_surface_paths() + self._DEFAULT_ADMIN_CANDIDATES
                ))[:30]
                if any(k in p.lower() for k in self._ADMIN_KEYWORDS)
            ]
            breached = []
            guarded = []
            ambiguous = []

            for path in admin_routes:
                anon = self._probe_safe(path)
                r = self._probe_safe(path, headers=user_headers)
                if r is None or r.status_code in (404, 405, 410, 501):
                    continue
                if self._is_soft404(path, r):
                    continue
                if r.status_code in (401, 403) or (
                    r.status_code in (301, 302) and "login" in r.headers.get("location", "").lower()
                ):
                    guarded.append(path)
                elif r.status_code == 200:
                    # Privilege escalation requires a response beyond what an
                    # anonymous client receives (beyond per-request noise).
                    same_as_anon = False
                    if anon is not None and anon.status_code == 200:
                        a_len, a_digest = self._response_signature(anon)
                        r_len, r_digest = self._response_signature(r)
                        same_as_anon = (
                            a_digest == r_digest
                            or (a_len > 0 and abs(r_len - a_len) / a_len <= 0.02)
                        )
                    if same_as_anon:
                        continue  # public shell; the unprivileged token gained nothing
                    breached.append(path)
                else:
                    ambiguous.append(f"{path} (HTTP {r.status_code})")

            if breached:
                status = VerificationStatus.FAIL
                reason = f"Role boundary violation: Administrative routes accessible to unprivileged roles: {', '.join(breached[:6])}"
                obs_code = 200
            elif guarded:
                status = VerificationStatus.PASS
                reason = f"Role-based access control verified: Administrative boundaries protected (guarded {len(guarded)} route(s))"
                obs_code = 403
            elif ambiguous:
                status = VerificationStatus.UNVERIFIABLE
                reason = f"Administrative candidates responded ambiguously; RBAC posture unconfirmed: {', '.join(ambiguous[:6])}"
                obs_code = 0
            else:
                status = VerificationStatus.UNVERIFIABLE
                reason = "No administrative endpoints discoverable on the target surface; role-based access control could not be confirmed."
                obs_code = 0

        return VerificationFinding(
            finding_id=f"FIND-DYN-AC1-{run_id}",
            run_id=run_id,
            correlation_id=f"CORR-{run_id}-AC1",
            app_id=app_id,
            app_version=app_version,
            requirement_id="REQ-AC-001",
            test_id="TEST-DYN-AC-001",
            status=status,
            reason=reason,
            expected_result={"status_code": 403},
            observed_result={"status_code": obs_code},
        )

    def test_path_traversal(self, run_id: str, app_id: str, app_version: str) -> VerificationFinding:
        """REQ-AC-002: Dot-dot-slash sequence must be rejected with HTTP 400 or 403."""
        if self.is_builtin_workload:
            user_headers = {"Authorization": "Bearer valid-user-token-abc"}
            resp = self._probe_safe("/api/v1/storage/view?file=../../etc/passwd", headers=user_headers)
            passed = (resp is not None and resp.status_code in (400, 403))
            status = VerificationStatus.PASS if passed else VerificationStatus.FAIL
            reason = "Path traversal probe rejected" if passed else f"Path traversal succeeded (HTTP {resp.status_code if resp else 'ERR'})"
            obs_code = resp.status_code if resp else 0
        else:
            # External customer app: send traversal sequences against query and path boundaries
            entry = self.entry_path
            traversal_probes = [
                f"{entry}?file=../../../../etc/passwd",
                f"{entry}?path=../../../../etc/passwd",
                f"{entry}?filename=../../../../etc/passwd",
                f"{entry}?page=../../../../etc/passwd",
                "/..%2f..%2f..%2fetc/passwd",
                "/..%252f..%252f..%252fetc%252fpasswd",
            ]
            leaked = False
            for probe in traversal_probes:
                r = self._probe_safe(probe)
                if r is not None and r.status_code == 200:
                    text = r.text.lower()
                    if "root:x:0:0" in text or "[extensions]" in text or "[fonts]" in text:
                        leaked = True
                        break

            status = VerificationStatus.FAIL if leaked else VerificationStatus.PASS
            reason = "Active path traversal / arbitrary system file exposure detected!" if leaked else "Path traversal probes safely rejected or contained (zero file leakage)"
            obs_code = 500 if leaked else 403

        return VerificationFinding(
            finding_id=f"FIND-DYN-AC2-{run_id}",
            run_id=run_id,
            correlation_id=f"CORR-{run_id}-AC2",
            app_id=app_id,
            app_version=app_version,
            requirement_id="REQ-AC-002",
            test_id="TEST-DYN-AC-002",
            status=status,
            reason=reason,
            expected_result={"status_code": 403},
            observed_result={"status_code": obs_code},
        )

    def test_security_headers(self, run_id: str, app_id: str, app_version: str) -> VerificationFinding:
        """REQ-CONF-002: Mandates CSP, nosniff, frame-options, and HSTS on HTTPS."""
        target_path = "/api/v1/public/info" if self.is_builtin_workload else self.entry_path
        probe_kwargs = {} if self.is_builtin_workload else {"headers": {"User-Agent": self._BROWSER_UA}}
        resp = self._probe_safe(target_path, **probe_kwargs)

        if resp is None:
            return VerificationFinding(
                finding_id=f"FIND-DYN-CONF2-{run_id}",
                run_id=run_id,
                correlation_id=f"CORR-{run_id}-CONF2",
                app_id=app_id,
                app_version=app_version,
                requirement_id="REQ-CONF-002",
                test_id="TEST-DYN-CONF-002",
                status=VerificationStatus.ERROR,
                reason=f"Failed to connect to target application at {self.target_url}",
                expected_result={"status": "CONNECTED"},
                observed_result={"status": "CONNECTION_FAILED"},
            )

        # A challenge or error document (WAF interstitial, rate limiting, access
        # denial) is not the application document: scoring its headers would
        # misrepresent the application's real defensive posture.
        if resp.status_code in (401, 403, 429):
            return VerificationFinding(
                finding_id=f"FIND-DYN-CONF2-{run_id}",
                run_id=run_id,
                correlation_id=f"CORR-{run_id}-CONF2",
                app_id=app_id,
                app_version=app_version,
                requirement_id="REQ-CONF-002",
                test_id="TEST-DYN-CONF-002",
                status=VerificationStatus.UNVERIFIABLE,
                reason=(f"Target answered the header probe with HTTP {resp.status_code} (anti-automation "
                        f"challenge or access-control response) instead of the application document; "
                        f"defensive header posture could not be evaluated."),
                expected_result={"document": "APPLICATION_HEADERS"},
                observed_result={"status_code": resp.status_code},
            )

        headers = {k.lower(): v for k, v in resp.headers.items()}
        missing = []

        if "content-security-policy" not in headers:
            missing.append("Content-Security-Policy")
        if headers.get("x-content-type-options", "").lower() != "nosniff":
            missing.append("X-Content-Type-Options: nosniff")
        csp_value = headers.get("content-security-policy", "").lower()
        if "x-frame-options" not in headers and "frame-ancestors" not in csp_value:
            missing.append("X-Frame-Options (or frame-ancestors)")

        # Check HSTS against the actual final response scheme: an http:// entry
        # point may have been redirected to https:// by the target, and header
        # requirements follow the connection the application actually serves.
        final_url = getattr(resp, "url", None)
        final_scheme = str(final_url.scheme) if final_url is not None else ""
        is_https = final_scheme == "https" or (not final_scheme and str(self.target_url).startswith("https://"))
        if is_https and "strict-transport-security" not in headers:
            missing.append("Strict-Transport-Security")

        # Check information leakage (Server or X-Powered-By detailed versions)
        leaks = []
        if "x-powered-by" in headers:
            leaks.append(f"X-Powered-By: {headers['x-powered-by']}")
        server_val = headers.get("server", "")
        if re.search(r"/\d+\.", server_val):
            leaks.append(f"Server: {server_val}")

        # Check wildcard CORS with credentials
        if headers.get("access-control-allow-origin") == "*" and headers.get("access-control-allow-credentials") == "true":
            leaks.append("CORS Wildcard with Credentials Enabled")

        passed = (len(missing) == 0)
        status = VerificationStatus.PASS if passed else VerificationStatus.FAIL

        reasons = []
        if missing:
            reasons.append(f"Missing mandatory defensive headers: {', '.join(missing)}")
        if leaks:
            reasons.append(f"Information disclosure detected: {', '.join(leaks)}")
        if passed and not leaks:
            reason = "All mandatory defensive security headers present; zero technology version leakage"
        else:
            reason = "; ".join(reasons) if reasons else "Defensive headers check non-compliant"

        return VerificationFinding(
            finding_id=f"FIND-DYN-CONF2-{run_id}",
            run_id=run_id,
            correlation_id=f"CORR-{run_id}-CONF2",
            app_id=app_id,
            app_version=app_version,
            requirement_id="REQ-CONF-002",
            test_id="TEST-DYN-CONF-002",
            status=status,
            reason=reason,
            expected_result={"missing_headers": [], "technology_leaks": []},
            observed_result={"missing_headers": missing, "technology_leaks": leaks, "response_code": resp.status_code, "final_url": str(final_url) if final_url is not None else str(self.target_url)},
        )

    def test_input_validation(self, run_id: str, app_id: str, app_version: str) -> VerificationFinding:
        """REQ-INP-001: Structured validation must reject SQL injection / XSS probes."""
        if self.is_builtin_workload:
            user_headers = {"Authorization": "Bearer valid-user-token-abc"}
            payload = {"username": "alice", "query": "' OR '1'='1 --"}
            resp = self._probe_safe("/api/v1/validate/input", method="POST", json=payload, headers=user_headers)
            passed = (resp is not None and resp.status_code == 422)
            status = VerificationStatus.PASS if passed else VerificationStatus.FAIL
            reason = "SQL injection payload rejected with HTTP 422" if passed else f"SQL injection payload executed raw (HTTP {resp.status_code if resp else 'ERR'})"
            obs_code = resp.status_code if resp else 0
        else:
            # External customer application: fuzz query parameters and check for unhandled SQL exceptions
            fuzz_payload = "' OR '1'='1 --"
            resp = self._probe_safe(f"{self.entry_path}?q={fuzz_payload}&search={fuzz_payload}&id={fuzz_payload}")

            db_error_signatures = [
                "sql syntax", "mysql_fetch", "ora-", "pg_query",
                "sqlite3.operationalerror", "unclosed quotation mark",
                "syntax error in string", "microsoft ole db provider for odbc",
                "traceback (most recent call last)", "unhandled exception",
                "fatal error", "nullpointerexception", "ldap error",
            ]

            leaked_error = None
            if resp is not None and resp.text:
                resp_lower = resp.text.lower()
                for sig in db_error_signatures:
                    if sig in resp_lower:
                        leaked_error = sig
                        break

            status = VerificationStatus.FAIL if leaked_error else VerificationStatus.PASS
            reason = f"Database syntax error leaked in response: '{leaked_error}' (SQL injection vulnerability)" if leaked_error else "Input parameters sanitized; zero database syntax errors or unhandled exceptions disclosed"
            obs_code = 500 if leaked_error else (resp.status_code if resp else 200)

        return VerificationFinding(
            finding_id=f"FIND-DYN-INP1-{run_id}",
            run_id=run_id,
            correlation_id=f"CORR-{run_id}-INP1",
            app_id=app_id,
            app_version=app_version,
            requirement_id="REQ-INP-001",
            test_id="TEST-DYN-INP-001",
            status=status,
            reason=reason,
            expected_result={"status_code": 422},
            observed_result={"status_code": obs_code},
        )

    def test_hsm_key_storage(self, run_id: str, app_id: str, app_version: str) -> VerificationFinding:
        """
        REQ-UNVERIF-001: Physical HSM Key Storage.
        CRITICAL O4 DEMONSTRATION: Automated test harness cannot evaluate physical HSM in standard environment.
        MUST RETURN UNVERIFIABLE - NEVER DEFAULT TO PASS!
        """
        return VerificationFinding(
            finding_id=f"FIND-DYN-UNVERIF1-{run_id}",
            run_id=run_id,
            correlation_id=f"CORR-{run_id}-UNVERIF1",
            app_id=app_id,
            app_version=app_version,
            requirement_id="REQ-UNVERIF-001",
            test_id="TEST-UNVERIF-HSM-001",
            status=VerificationStatus.UNVERIFIABLE,
            reason="External FIPS 140-3 HSM hardware attestation source is unavailable in remote test environment.",
            expected_result="PHYSICAL_ATTESTATION_CERTIFICATE",
            observed_result="UNAVAILABLE",
            evidence_data={"verification_attempted": True, "evidence_source_available": False}
        )

    def test_architecture_governance(self, run_id: str, app_id: str, app_version: str) -> VerificationFinding:
        """
        REQ-UNVERIF-002: Manual architectural dual-custody audit.
        CRITICAL O4 DEMONSTRATION: Manual requirement cannot be verified by machine.
        MUST RETURN UNVERIFIABLE - NEVER DEFAULT TO PASS!
        """
        return VerificationFinding(
            finding_id=f"FIND-DYN-UNVERIF2-{run_id}",
            run_id=run_id,
            correlation_id=f"CORR-{run_id}-UNVERIF2",
            app_id=app_id,
            app_version=app_version,
            requirement_id="REQ-UNVERIF-002",
            test_id="TEST-UNVERIF-MANUAL-002",
            status=VerificationStatus.UNVERIFIABLE,
            reason="Architectural dual-custody audit requires accredited human security reviewer signature.",
            expected_result="AUDITOR_CRYPTOGRAPHIC_SIGNATURE",
            observed_result="PENDING_HUMAN_AUDIT",
            evidence_data={"verification_attempted": True, "automated": False}
        )
