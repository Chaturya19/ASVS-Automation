"""
CYBER-64: High-Entropy & Pattern-Based Secret Scanner Adapter
Software Modelling & DevOps Specialization

Implements high-fidelity secret scanning:
  - Shannon entropy calculation (H >= 4.5) on credential tokens
  - Signature patterns (AWS, GitHub, OpenAI, Slack, Private Keys, Generic Secrets)
  - Exclusion of mock placeholders and test fixtures
  - Strict masking of detected secrets in evidence payloads (AC-W, REG-23)
  - ASVS Mapping: v5.0.0-15.3.1 (Secret Management)
"""

import math
import re
import time
from pathlib import Path
from typing import Dict, Any, List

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


class SecretScannerAdapter(BaseVerificationAdapter):
    """
    Production-grade secret scanner adapter.
    ASVS Mapping: v5.0.0-15.3.1 (Secret Management and Secure Storage)
    """

    EXCLUDED_DIRS = {
        ".venv", "venv", "env", ".git", ".pytest_cache", "__pycache__",
        "node_modules", "site-packages", "dist", "build", "fixtures"
    }

    TARGET_EXTENSIONS = {
        ".py", ".json", ".yaml", ".yml", ".env", ".toml", ".ini",
        ".conf", ".cfg", ".sh", ".bash", ".js", ".ts", ".html"
    }

    PATTERNS = [
        (
            "AWS_ACCESS_KEY",
            re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
            Severity.CRITICAL,
            "AWS Access Key ID"
        ),
        (
            "AWS_SECRET_KEY",
            re.compile(r"(?i)aws[_\-]?secret[_\-]?access[_\-]?key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"),
            Severity.CRITICAL,
            "AWS Secret Access Key"
        ),
        (
            "GITHUB_PAT",
            re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,255})\b"),
            Severity.CRITICAL,
            "GitHub Personal Access Token"
        ),
        (
            "OPENAI_KEY",
            re.compile(r"\b(sk-[A-Za-z0-9]{48,})\b"),
            Severity.HIGH,
            "OpenAI API Key"
        ),
        (
            "SLACK_TOKEN",
            re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
            Severity.HIGH,
            "Slack OAuth Token"
        ),
        (
            "PRIVATE_KEY",
            re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
            Severity.CRITICAL,
            "Asymmetric Private Key Block"
        ),
        (
            "GENERIC_SECRET_ASSIGNMENT",
            re.compile(r"(?i)(?:api_key|apikey|secret_key|client_secret|password)\s*[:=]\s*['\"]([a-zA-Z0-9_\-]{20,})['\"]"),
            Severity.HIGH,
            "Generic High-Entropy Credential Assignment"
        )
    ]

    PLACEHOLDER_SUBSTRINGS = {
        "example", "dummy", "sample", "placeholder", "fake", "test",
        "xxxx", "your-api-key", "changeme", "dummy_secret_hash",
        "test_secret", "none", "true", "false", "mock", "<your",
        "token_here", "insert_here"
    }

    def __init__(
        self,
        name: str = "secret_scanner_adapter",
        version: str = "1.0.0",
        state: AdapterState = AdapterState.PRODUCTION_VALIDATED,
        ruleset_version: str = "2026.04.01",
        min_entropy: float = 4.5
    ):
        super().__init__(name=name, version=version, state=state, ruleset_version=ruleset_version)
        self.min_entropy = min_entropy

    @staticmethod
    def calculate_shannon_entropy(data: str) -> float:
        """Calculates Shannon entropy in bits per character."""
        if not data:
            return 0.0
        entropy = 0.0
        length = len(data)
        frequencies: Dict[str, int] = {}
        for char in data:
            frequencies[char] = frequencies.get(char, 0) + 1
        for count in frequencies.values():
            p_x = count / length
            entropy -= p_x * math.log2(p_x)
        return entropy

    @staticmethod
    def mask_secret(secret: str) -> str:
        """Masks sensitive secret tokens for safe storage in evidence records."""
        if len(secret) <= 8:
            return "********"
        prefix = secret[:4]
        suffix = secret[-2:]
        masked_len = max(len(secret) - 6, 4)
        return f"{prefix}{'*' * masked_len}{suffix}"

    def _is_placeholder(self, candidate: str) -> bool:
        """Determines if a matched token is a benign placeholder or mock value."""
        lowered = candidate.lower()
        if any(ph in lowered for ph in self.PLACEHOLDER_SUBSTRINGS):
            return True
        # Check if repetitive chars e.g. aaaaaaa
        if len(set(lowered)) <= 3 and len(candidate) > 10:
            return True
        return False

    def _collect_files(self, root_dir: Path) -> List[Path]:
        """Gathers text files excluding virtualenvs and fixtures."""
        files = []
        for p in root_dir.rglob("*"):
            if not p.is_file():
                continue
            parts = set(p.parts)
            if any(exc in parts for exc in self.EXCLUDED_DIRS):
                continue
            if p.suffix.lower() in self.TARGET_EXTENSIONS or p.name.startswith(".env"):
                files.append(p)
        return files

    def execute_verification(
        self,
        asvs_id: str,
        target_context: Dict[str, Any],
        run_id: str
    ) -> VerificationResult:
        start_time = time.time()
        target_id = target_context.get("target_id", "unknown_target")
        target_version = target_context.get("target_version", "1.0.0")
        workspace_path = target_context.get("workspace_path")

        if not workspace_path:
            duration_ms = (time.time() - start_time) * 1000
            return VerificationResult(
                verification_id=f"VERIF-SEC-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-SEC-LEAK-01",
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
                reason="No workspace_path supplied in target_context. Cannot scan for secrets.",
                expected_behavior={"workspace_accessible": True},
                observed_behavior={"workspace_path": None},
                duration_ms=duration_ms
            )

        try:
            target_dir = SandboxManager.sanitize_path(workspace_path, workspace_path)
            if not target_dir.exists():
                raise FileNotFoundError(f"Target workspace directory {workspace_path} does not exist.")
        except Exception as exc:
            duration_ms = (time.time() - start_time) * 1000
            return VerificationResult(
                verification_id=f"VERIF-SEC-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-SEC-LEAK-01",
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
                reason=f"Workspace sandboxing error during secret scan: {str(exc)}",
                expected_behavior={"workspace_accessible": True},
                observed_behavior={"error": str(exc)},
                evidence_data={"error_type": type(exc).__name__},
                duration_ms=duration_ms
            )

        target_files = self._collect_files(target_dir)
        if not target_files:
            duration_ms = (time.time() - start_time) * 1000
            return VerificationResult(
                verification_id=f"VERIF-SEC-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-SEC-LEAK-01",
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
                reason="Target workspace contains zero eligible configuration or source files to inspect.",
                expected_behavior={"files_analyzed": False},
                observed_behavior={"files_found": 0},
                duration_ms=duration_ms
            )

        detected_secrets: List[Dict[str, Any]] = []
        unreadable_files: List[Dict[str, str]] = []
        scanned_count = 0

        for file_path in target_files:
            rel_path = str(file_path.relative_to(target_dir))
            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
                scanned_count += 1
                lines = content.splitlines()

                for line_idx, line in enumerate(lines, start=1):
                    # Test patterns
                    for pattern_id, regex, severity, desc in self.PATTERNS:
                        for match in regex.finditer(line):
                            raw_val = match.group(1) if match.groups() else match.group(0)
                            if self._is_placeholder(raw_val):
                                continue

                            # For generic assignments, also verify high entropy
                            if pattern_id == "GENERIC_SECRET_ASSIGNMENT":
                                entropy = self.calculate_shannon_entropy(raw_val)
                                if entropy < self.min_entropy:
                                    continue

                            masked_val = self.mask_secret(raw_val)
                            detected_secrets.append({
                                "rule_id": pattern_id,
                                "description": desc,
                                "severity": severity,
                                "file": rel_path,
                                "line": line_idx,
                                "masked_token": masked_val,
                                "asvs_id": "v5.0.0-15.3.1"
                            })
            except (IOError, OSError, PermissionError) as exc:
                unreadable_files.append({"file": rel_path, "error": str(exc)})

        duration_ms = (time.time() - start_time) * 1000

        # Enforce error invariant if files could not be read
        if unreadable_files:
            return VerificationResult(
                verification_id=f"VERIF-SEC-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-SEC-LEAK-01",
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
                reason=f"Secret scanner encountered unreadable files ({len(unreadable_files)} file(s)). Must not silently pass unanalyzed assets.",
                expected_behavior={"all_files_readable": True},
                observed_behavior={"unreadable_files": unreadable_files, "scanned_files": scanned_count},
                evidence_data={"unreadable_count": len(unreadable_files)},
                duration_ms=duration_ms
            )

        if detected_secrets:
            max_severity = Severity.CRITICAL if any(s["severity"] == Severity.CRITICAL for s in detected_secrets) else Severity.HIGH
            return VerificationResult(
                verification_id=f"VERIF-SEC-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-SEC-LEAK-01",
                capability=VerificationCapability.AUTOMATED_SUPPORTED,
                applicability=ApplicabilityStatus.APPLICABLE,
                status=VerificationStatus.FAIL,
                severity=max_severity,
                confidence="CONFIRMED",
                policy_mandatory=True,
                adapter_name=self.name,
                adapter_version=self.version,
                adapter_state=self.state,
                ruleset_version=self.ruleset_version,
                execution_status="COMPLETE",
                reason=f"Detected {len(detected_secrets)} hardcoded secret(s) or cryptographic credential(s).",
                expected_behavior={"zero_hardcoded_secrets": True},
                observed_behavior={"secrets_found": len(detected_secrets), "scanned_files": scanned_count},
                evidence_data={
                    "locations": [{"file": s["file"], "line": s["line"], "rule": s["rule_id"], "token": s["masked_token"]} for s in detected_secrets]
                },
                duration_ms=duration_ms
            )

        # All clean
        return VerificationResult(
            verification_id=f"VERIF-SEC-{run_id}-{asvs_id}",
            run_id=run_id,
            target_id=target_id,
            target_version=target_version,
            asvs_id=asvs_id,
            test_id="TEST-SEC-LEAK-01",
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
            reason=f"Secret scanner inspected {scanned_count} configuration and source files. Zero exposed credentials found.",
            expected_behavior={"zero_hardcoded_secrets": True},
            observed_behavior={"scanned_files": scanned_count, "secrets_found": 0},
            evidence_data={"total_scanned_files": scanned_count},
            duration_ms=duration_ms
        )
