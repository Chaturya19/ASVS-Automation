"""
CYBER-64: Python AST Security Analysis Adapter
Software Modelling & DevOps Specialization

Performs semantic abstract syntax tree (AST) traversal to detect dangerous sinks:
  - Command injection (os.system, subprocess with shell=True)
  - Arbitrary code execution (eval, exec)
  - Unsafe deserialization (pickle.loads, yaml.load without SafeLoader)
  - Insecure debug flags (debug=True, DEBUG = True)

Enforces strict error handling (unreadable file -> ERROR, never silent PASS).
"""

import ast
import os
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


class DangerousSinkDetector(ast.NodeVisitor):
    """Inspects AST nodes for dangerous function calls, sinks, and security antipatterns."""

    def __init__(self, filename: str, lines: List[str]):
        self.filename = filename
        self.lines = lines
        self.findings: List[Dict[str, Any]] = []

    def _get_snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()
        return ""

    def visit_Call(self, node: ast.Call):
        func_name = ""
        # e.g., eval(payload)
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
            if func_name in ("eval", "exec"):
                self.findings.append({
                    "sink_type": "DYNAMIC_CODE_EXECUTION",
                    "sink_name": func_name,
                    "filename": self.filename,
                    "line": node.lineno,
                    "snippet": self._get_snippet(node.lineno),
                    "severity": Severity.CRITICAL,
                    "asvs_id": "v5.0.0-2.1.1",
                    "description": f"Use of dynamic code execution function '{func_name}' allows arbitrary code injection."
                })

        # e.g., os.system(cmd), subprocess.run(..., shell=True)
        elif isinstance(node.func, ast.Attribute):
            module_name = ""
            if isinstance(node.func.value, ast.Name):
                module_name = node.func.value.id
            attr_name = node.func.attr
            full_call = f"{module_name}.{attr_name}" if module_name else attr_name

            # Check os.system, os.popen
            if full_call in ("os.system", "os.popen"):
                self.findings.append({
                    "sink_type": "COMMAND_INJECTION",
                    "sink_name": full_call,
                    "filename": self.filename,
                    "line": node.lineno,
                    "snippet": self._get_snippet(node.lineno),
                    "severity": Severity.CRITICAL,
                    "asvs_id": "v5.0.0-2.1.1",
                    "description": f"Execution of operating system command via '{full_call}' creates direct command injection risk."
                })

            # Check subprocess calls with shell=True
            elif module_name == "subprocess" and attr_name in ("run", "Popen", "call", "check_call", "check_output"):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        self.findings.append({
                            "sink_type": "COMMAND_INJECTION_SHELL_TRUE",
                            "sink_name": f"subprocess.{attr_name}(shell=True)",
                            "filename": self.filename,
                            "line": node.lineno,
                            "snippet": self._get_snippet(node.lineno),
                            "severity": Severity.CRITICAL,
                            "asvs_id": "v5.0.0-2.1.1",
                            "description": f"Invocation of '{full_call}' with shell=True bypasses argument escaping and introduces command injection."
                        })

            # Check pickle.loads / pickle.load
            elif module_name == "pickle" and attr_name in ("load", "loads"):
                self.findings.append({
                    "sink_type": "INSECURE_DESERIALIZATION",
                    "sink_name": full_call,
                    "filename": self.filename,
                    "line": node.lineno,
                    "snippet": self._get_snippet(node.lineno),
                    "severity": Severity.HIGH,
                    "asvs_id": "v5.0.0-2.1.1",
                    "description": f"Insecure deserialization of untrusted data via '{full_call}' enables arbitrary object instantiation."
                })

            # Check yaml.load without SafeLoader
            elif module_name == "yaml" and attr_name == "load":
                has_safe_loader = False
                for kw in node.keywords:
                    if kw.arg == "Loader":
                        if isinstance(kw.value, ast.Attribute) and kw.value.attr in ("SafeLoader", "CSafeLoader"):
                            has_safe_loader = True
                if not has_safe_loader:
                    self.findings.append({
                        "sink_type": "INSECURE_YAML_DESERIALIZATION",
                        "sink_name": "yaml.load(unsafe)",
                        "filename": self.filename,
                        "line": node.lineno,
                        "snippet": self._get_snippet(node.lineno),
                        "severity": Severity.HIGH,
                        "asvs_id": "v5.0.0-2.1.1",
                        "description": "yaml.load invoked without SafeLoader allows arbitrary Python object instantiation."
                    })

            # Check app.run(debug=True)
            elif attr_name == "run":
                for kw in node.keywords:
                    if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        self.findings.append({
                            "sink_type": "PRODUCTION_DEBUG_ENABLED",
                            "sink_name": "app.run(debug=True)",
                            "filename": self.filename,
                            "line": node.lineno,
                            "snippet": self._get_snippet(node.lineno),
                            "severity": Severity.HIGH,
                            "asvs_id": "v5.0.0-13.1.1",
                            "description": "Application server execution with debug=True enables interactive debug console in production."
                        })

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        # Detect DEBUG = True
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id == "DEBUG":
                if isinstance(node.value, ast.Constant) and node.value.value is True:
                    self.findings.append({
                        "sink_type": "DEBUG_FLAG_ENABLED",
                        "sink_name": "DEBUG = True",
                        "filename": self.filename,
                        "line": node.lineno,
                        "snippet": self._get_snippet(node.lineno),
                        "severity": Severity.MEDIUM,
                        "asvs_id": "v5.0.0-13.1.1",
                        "description": "Global DEBUG setting set to True exposes stack traces and internal application state."
                    })
        self.generic_visit(node)


class ASTSecurityVisitorAdapter(BaseVerificationAdapter):
    """
    Production-grade SAST adapter performing AST semantic analysis on Python targets.
    ASVS Mapping:
      - v5.0.0-2.1.1 (Injection and Validation)
      - v5.0.0-13.1.1 (Security Configuration / Debug flags)
    """

    EXCLUDED_DIRS = {
        ".venv", "venv", "env", ".git", ".pytest_cache", "__pycache__",
        "node_modules", "site-packages", "dist", "build", "fixtures"
    }

    def __init__(
        self,
        name: str = "ast_sast_adapter",
        version: str = "1.0.0",
        state: AdapterState = AdapterState.PRODUCTION_VALIDATED,
        ruleset_version: str = "2026.04.01"
    ):
        super().__init__(name=name, version=version, state=state, ruleset_version=ruleset_version)

    def _collect_python_files(self, root_dir: Path) -> List[Path]:
        """Gathers production Python source files, strictly excluding virtual environments and fixtures."""
        py_files = []
        for p in root_dir.rglob("*.py"):
            parts = set(p.parts)
            if any(exc in parts for exc in self.EXCLUDED_DIRS):
                continue
            py_files.append(p)
        return py_files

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
                verification_id=f"VERIF-SAST-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-SAST-AST-01",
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
                reason="No workspace_path supplied in target_context. Cannot locate source files for SAST.",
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
                verification_id=f"VERIF-SAST-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-SAST-AST-01",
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
                reason=f"Workspace sandboxing error: {str(exc)}",
                expected_behavior={"workspace_accessible": True},
                observed_behavior={"error": str(exc)},
                evidence_data={"error_type": type(exc).__name__},
                duration_ms=duration_ms
            )

        py_files = self._collect_python_files(target_dir)
        if not py_files:
            duration_ms = (time.time() - start_time) * 1000
            return VerificationResult(
                verification_id=f"VERIF-SAST-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-SAST-AST-01",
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
                reason="Target workspace contains zero Python source files to inspect.",
                expected_behavior={"python_code_analyzed": False},
                observed_behavior={"files_found": 0},
                duration_ms=duration_ms
            )

        all_findings: List[Dict[str, Any]] = []
        unreadable_files: List[Dict[str, str]] = []
        scanned_count = 0

        for file_path in py_files:
            rel_path = str(file_path.relative_to(target_dir))
            try:
                content = file_path.read_text(encoding="utf-8")
                lines = content.splitlines()
                tree = ast.parse(content, filename=rel_path)
                detector = DangerousSinkDetector(rel_path, lines)
                detector.visit(tree)
                all_findings.extend(detector.findings)
                scanned_count += 1
            except (IOError, OSError, PermissionError) as exc:
                # Invariant REG-09: Unreadable file must produce ERROR, never silent PASS
                unreadable_files.append({"file": rel_path, "error": str(exc), "type": "IOError"})
            except SyntaxError as exc:
                unreadable_files.append({"file": rel_path, "error": f"Syntax error at line {exc.lineno}: {exc.msg}", "type": "SyntaxError"})

        # Check environment configuration drift for ASVS v5.0.0-13.1.1 (Security Configuration / Debug flags)
        if os.environ.get("APP_DEBUG", "").lower() in ("true", "1") or os.environ.get("DEBUG", "").lower() in ("true", "1"):
            all_findings.append({
                "sink_type": "RUNTIME_DEBUG_ENABLED",
                "sink_name": "APP_DEBUG=true",
                "filename": "runtime_environment",
                "line": 1,
                "snippet": "APP_DEBUG=true",
                "severity": Severity.HIGH,
                "asvs_id": "v5.0.0-13.1.1",
                "description": "Production debug flag APP_DEBUG=true is active in environment, exposing verbose error traces."
            })

        duration_ms = (time.time() - start_time) * 1000

        # Enforce invariant REG-09: unreadable file halts verification as ERROR

        if unreadable_files:
            return VerificationResult(
                verification_id=f"VERIF-SAST-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-SAST-AST-01",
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
                reason=f"SAST encountered unreadable or malformed files ({len(unreadable_files)} file(s)). Must not silently pass unanalyzed code.",
                expected_behavior={"all_files_parseable": True},
                observed_behavior={"unreadable_files": unreadable_files, "successfully_scanned": scanned_count},
                evidence_data={"unreadable_count": len(unreadable_files)},
                duration_ms=duration_ms
            )

        # Filter findings relevant to the requested ASVS requirement
        # E.g. v5.0.0-2.1.1 matches injection/sinks, v5.0.0-13.1.1 matches configuration/debug
        relevant_findings = [f for f in all_findings if f.get("asvs_id") == asvs_id or asvs_id in ("v5.0.0-2.1.1", "v5.0.0-15.1.1")]
        # If asvs_id is generic or specifically 2.1.1, consider command injection / eval findings
        if not relevant_findings and asvs_id == "v5.0.0-2.1.1":
            relevant_findings = [f for f in all_findings if f["sink_type"] in ("COMMAND_INJECTION", "COMMAND_INJECTION_SHELL_TRUE", "DYNAMIC_CODE_EXECUTION", "INSECURE_DESERIALIZATION")]
        elif not relevant_findings and asvs_id == "v5.0.0-13.1.1":
            relevant_findings = [f for f in all_findings if f["sink_type"] in ("PRODUCTION_DEBUG_ENABLED", "DEBUG_FLAG_ENABLED")]

        if relevant_findings:
            max_severity = Severity.CRITICAL if any(f.get("severity") == Severity.CRITICAL for f in relevant_findings) else Severity.HIGH
            return VerificationResult(
                verification_id=f"VERIF-SAST-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_id,
                target_version=target_version,
                asvs_id=asvs_id,
                test_id="TEST-SAST-AST-01",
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
                reason=f"SAST detected {len(relevant_findings)} dangerous code pattern(s) violating {asvs_id}.",
                expected_behavior={"no_dangerous_sinks": True},
                observed_behavior={"findings": relevant_findings, "scanned_files": scanned_count},
                evidence_data={
                    "locations": [{"file": f["filename"], "line": f["line"], "sink": f["sink_name"]} for f in relevant_findings]
                },
                duration_ms=duration_ms
            )

        # Successful clean pass
        return VerificationResult(
            verification_id=f"VERIF-SAST-{run_id}-{asvs_id}",
            run_id=run_id,
            target_id=target_id,
            target_version=target_version,
            asvs_id=asvs_id,
            test_id="TEST-SAST-AST-01",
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
            reason=f"AST security traversal completed across {scanned_count} file(s). Zero violations found for {asvs_id}.",
            expected_behavior={"no_dangerous_sinks": True},
            observed_behavior={"scanned_files": scanned_count, "violations": 0},
            evidence_data={"total_scanned_files": scanned_count},
            duration_ms=duration_ms
        )
