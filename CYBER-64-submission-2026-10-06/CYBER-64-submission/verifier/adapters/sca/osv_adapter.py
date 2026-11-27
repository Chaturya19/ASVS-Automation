"""
CYBER-64: OSV Software Composition Analysis (SCA) Adapter
Software Modelling & DevOps Specialization

Queries the official Open Source Vulnerabilities (OSV) API (https://api.osv.dev/v1/query)
for authentic CVE / GHSA identifiers. Enforces cache staleness tracking,
fail-closed error handling (no network -> UNVERIFIABLE, NEVER PASS),
and strict ASVS v5.0.0 requirement mapping.
"""

import re
import json
import time
import httpx
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple

from verifier.adapters.base import BaseVerificationAdapter
from verifier.contracts import (
    VerificationResult,
    VerificationStatus,
    VerificationCapability,
    ApplicabilityStatus,
    AdapterState,
    Severity
)
from verifier.security.ssrf import SandboxManager


class OSVVerificationAdapter(BaseVerificationAdapter):
    """
    Production-grade SCA adapter querying OSV API for real dependency vulnerabilities.
    ASVS Mapping: v5.0.0-15.2.1 (Component and Dependency Management)
    """

    OSV_QUERY_URL = "https://api.osv.dev/v1/query"
    DEFAULT_CACHE_DIR = Path(".cache/osv")
    MAX_CACHE_AGE_SECONDS = 86400  # 24 hours

    def __init__(
        self,
        name: str = "osv_sca_adapter",
        version: str = "1.0.0",
        state: AdapterState = AdapterState.PRODUCTION_VALIDATED,
        ruleset_version: str = "2026.04.01",
        cache_dir: Optional[Path] = None,
        timeout_seconds: float = 6.0
    ):
        super().__init__(name=name, version=version, state=state, ruleset_version=ruleset_version)
        self.cache_dir = cache_dir or self.DEFAULT_CACHE_DIR
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.timeout_seconds = timeout_seconds

    def _parse_requirements_txt(self, file_path: Path) -> List[Dict[str, str]]:
        """Parses pinned dependencies from requirements.txt."""
        dependencies = []
        if not file_path.exists():
            return dependencies

        content = file_path.read_text(encoding="utf-8")
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue

            # Match pinned versions: package==version
            match = re.match(r"^([A-Za-z0-9_.\-]+)==([A-Za-z0-9_.\-]+)", line)
            if match:
                dependencies.append({
                    "name": match.group(1),
                    "version": match.group(2),
                    "ecosystem": "PyPI"
                })
            else:
                # Also accept >= or loosely specified if pinned not available
                loose = re.match(r"^([A-Za-z0-9_.\-]+)(?:>=|<=|~=|>|<)?([A-Za-z0-9_.\-]*)", line)
                if loose and loose.group(2):
                    dependencies.append({
                        "name": loose.group(1),
                        "version": loose.group(2),
                        "ecosystem": "PyPI"
                    })
        return dependencies

    def _query_osv_package(
        self,
        package_name: str,
        version: str,
        ecosystem: str = "PyPI"
    ) -> Tuple[Optional[List[Dict[str, Any]]], bool, Optional[str]]:
        """
        Queries OSV database for a single package.
        Returns: (vulns_list, is_cached_stale, error_message)
        """
        cache_file = self.cache_dir / f"{ecosystem}_{package_name}_{version}.json"

        # Check local cache first
        if cache_file.exists():
            try:
                cached_data = json.loads(cache_file.read_text(encoding="utf-8"))
                cached_time = cached_data.get("cached_at", 0)
                age = time.time() - cached_time
                is_stale = age > self.MAX_CACHE_AGE_SECONDS
                if not is_stale:
                    return cached_data.get("vulns", []), False, None
            except Exception:
                pass  # Fall through to live query if cache is corrupt

        # Perform live query
        payload = {
            "package": {
                "name": package_name,
                "ecosystem": ecosystem
            },
            "version": version
        }

        try:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                resp = client.post(self.OSV_QUERY_URL, json=payload)
                if resp.status_code == 200:
                    data = resp.json()
                    vulns = data.get("vulns", [])
                    # Cache result
                    try:
                        cache_file.write_text(
                            json.dumps({
                                "cached_at": time.time(),
                                "vulns": vulns
                            }, indent=2),
                            encoding="utf-8"
                        )
                    except Exception:
                        pass
                    return vulns, False, None
                elif resp.status_code == 404:
                    return [], False, None
                else:
                    return None, False, f"OSV API returned HTTP {resp.status_code}"
        except httpx.RequestError as exc:
            # Check if stale cache is available as fallback with warning
            if cache_file.exists():
                try:
                    cached_data = json.loads(cache_file.read_text(encoding="utf-8"))
                    return cached_data.get("vulns", []), True, f"Network failed ({exc}); using stale cache"
                except Exception:
                    pass
            return None, False, f"Network error contacting OSV API: {str(exc)}"

    def execute_verification(
        self,
        asvs_id: str,
        target_context: Dict[str, Any],
        run_id: str
    ) -> VerificationResult:
        """
        Executes SCA verification against target dependencies.
        Enforces fail-closed rules: missing dependencies or network failure NEVER equals PASS.
        """
        start_time = time.time()
        target_id = target_context.get("target_id", "unknown_target")
        target_version = target_context.get("target_version", "1.0.0")
        workspace_path = target_context.get("workspace_path")
        dependencies = target_context.get("dependencies", [])

        # Extract dependencies from manifest if workspace_path is provided
        if workspace_path and not dependencies:
            try:
                base_dir = SandboxManager.sanitize_path(workspace_path, workspace_path)
                req_file = base_dir / "requirements.txt"
                if req_file.exists():
                    dependencies = self._parse_requirements_txt(req_file)
            except Exception as exc:
                duration_ms = (time.time() - start_time) * 1000
                return VerificationResult(
                    verification_id=f"VERIF-SCA-{run_id}-{asvs_id}",
                    run_id=run_id,
                    target_id=target_id,
                    target_version=target_version,
                    asvs_id=asvs_id,
                    test_id="TEST-SCA-OSV-01",
                    capability=VerificationCapability.AUTOMATED_SUPPORTED,
                    applicability=ApplicabilityStatus.APPLICABLE,
                    status=VerificationStatus.ERROR,
                    severity=Severity.HIGH,
                    policy_mandatory=True,
                    adapter_name=self.name,
                    adapter_version=self.version,
                    adapter_state=self.state,
                    ruleset_version=self.ruleset_version,
                    execution_status="FAILED",
                    reason=f"Failed to access workspace manifest: {str(exc)}",
                    expected_behavior={"manifest_accessible": True},
                    observed_behavior={"error": str(exc)},
                    evidence_data={"error_type": type(exc).__name__},
                    duration_ms=duration_ms
                )

        if not dependencies:
            duration_ms = (time.time() - start_time) * 1000
            return VerificationResult(
                verification_id=f"VERIF-SCA-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-SCA-OSV-01",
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
                reason="No dependency manifest (e.g. requirements.txt) detected in target workspace. Cannot verify third-party libraries.",
                expected_behavior={"dependencies_present": True},
                observed_behavior={"dependencies_found": 0},
                evidence_data={"scanned_files": ["requirements.txt"]},
                duration_ms=duration_ms
            )

        # Query OSV for each dependency
        total_vulns = []
        stale_queries = []
        failed_queries = []
        scanned_packages = []

        for dep in dependencies:
            pkg_name = dep.get("name")
            version = dep.get("version")
            ecosystem = dep.get("ecosystem", "PyPI")
            if not pkg_name or not version:
                continue

            scanned_packages.append(f"{pkg_name}=={version}")
            vulns, is_stale, err = self._query_osv_package(pkg_name, version, ecosystem)

            if err:
                failed_queries.append({"package": pkg_name, "version": version, "error": err})
            if is_stale:
                stale_queries.append(f"{pkg_name}=={version}")
            if vulns:
                for v in vulns:
                    total_vulns.append({
                        "package": pkg_name,
                        "version": version,
                        "id": v.get("id"),
                        "aliases": v.get("aliases", []),
                        "summary": v.get("summary", "No summary provided"),
                        "details": v.get("details", "")[:300],
                        "severity": v.get("database_specific", {}).get("severity", "HIGH")
                    })

        duration_ms = (time.time() - start_time) * 1000

        # Enforce invariant: if queries failed due to network and there are missing results, UNVERIFIABLE
        if failed_queries and not total_vulns:
            return VerificationResult(
                verification_id=f"VERIF-SCA-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-SCA-OSV-01",
                capability=VerificationCapability.AUTOMATED_SUPPORTED,
                applicability=ApplicabilityStatus.APPLICABLE,
                status=VerificationStatus.UNVERIFIABLE,
                severity=Severity.HIGH,
                policy_mandatory=True,
                adapter_name=self.name,
                adapter_version=self.version,
                adapter_state=self.state,
                ruleset_version=self.ruleset_version,
                execution_status="PARTIAL",
                reason=f"OSV database queries failed for {len(failed_queries)} package(s). Cannot verify dependency security without database response.",
                expected_behavior={"osv_reachable": True, "dependencies_verified": len(scanned_packages)},
                observed_behavior={"failed_queries": failed_queries, "scanned_packages": scanned_packages},
                evidence_data={"failed_count": len(failed_queries), "stale_count": len(stale_queries)},
                duration_ms=duration_ms
            )

        if total_vulns:
            return VerificationResult(
                verification_id=f"VERIF-SCA-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-SCA-OSV-01",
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
                reason=f"Detected {len(total_vulns)} authentic open-source vulnerability advisory matches in dependencies.",
                expected_behavior={"zero_known_vulnerabilities": True},
                observed_behavior={
                    "vulnerabilities_found": len(total_vulns),
                    "vulnerabilities": total_vulns,
                    "packages_scanned": scanned_packages
                },
                evidence_data={
                    "vuln_ids": [v["id"] for v in total_vulns],
                    "aliases": [a for v in total_vulns for a in v["aliases"]]
                },
                duration_ms=duration_ms
            )

        # All packages clean and query succeeded
        return VerificationResult(
            verification_id=f"VERIF-SCA-{run_id}-{asvs_id}",
            run_id=run_id,
            target_id=target_id,
            target_version=target_version,
            asvs_id=asvs_id,
            test_id="TEST-SCA-OSV-01",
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
            reason=f"Queried OSV database for {len(scanned_packages)} package(s). Zero known vulnerabilities found.",
            expected_behavior={"zero_known_vulnerabilities": True},
            observed_behavior={
                "packages_scanned": scanned_packages,
                "vulnerabilities_found": 0,
                "stale_cache_count": len(stale_queries)
            },
            evidence_data={"scanned_count": len(scanned_packages), "ecosystem": "PyPI"},
            duration_ms=duration_ms
        )
