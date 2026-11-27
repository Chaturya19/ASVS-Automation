"""
CYBER-64: Verification Adapter Registry & Qualification Subsystem
Software Modelling & DevOps Specialization

Tracks all registered verification adapters, their qualification lifecycle,
and mappings to ASVS v5.0.0 requirement identifiers.
"""

from pathlib import Path
from typing import Dict, Any, List, Optional

from verifier.adapters.base import BaseVerificationAdapter
from verifier.contracts import AdapterState, VerificationResult, VerificationStatus
from verifier.adapters.sca.osv_adapter import OSVVerificationAdapter
from verifier.adapters.sast.ast_visitor import ASTSecurityVisitorAdapter
from verifier.adapters.secrets.gitleaks_adapter import SecretScannerAdapter
from verifier.adapters.dast.openapi_probe import OpenAPIDASTProbeAdapter
from verifier.adapters.configuration.header_auditor import SecurityHeaderAuditorAdapter


class AdapterRegistry:
    """Central registry and dispatch engine for verification adapters."""

    QUALIFICATIONS_DIR = Path("verifier/adapters/qualifications")

    # Mapping of ASVS v5.0.0 Requirement ID -> Primary Adapter Class
    REQUIREMENT_ADAPTER_MAP = {
        # Supply Chain & Dependencies
        "v5.0.0-15.2.1": OSVVerificationAdapter,
        # Secure Coding & Injection / Sinks
        "v5.0.0-2.1.1": ASTSecurityVisitorAdapter,
        # Configuration & Debug Flags
        "v5.0.0-13.1.1": ASTSecurityVisitorAdapter,
        # Secret Management
        "v5.0.0-15.3.1": SecretScannerAdapter,
        # Authorization & Access Control
        "v5.0.0-8.1.1": OpenAPIDASTProbeAdapter,
        # API Probing
        "v5.0.0-4.1.1": OpenAPIDASTProbeAdapter,
        # Defensive Headers
        "v5.0.0-13.2.1": SecurityHeaderAuditorAdapter,
        # Cookie Security
        "v5.0.0-7.2.1": SecurityHeaderAuditorAdapter,
    }

    def __init__(self):
        self._instances: Dict[str, BaseVerificationAdapter] = {}
        self._initialize_adapters()

    def _initialize_adapters(self):
        """Instantiates default production-validated adapters."""
        self._instances["osv_sca_adapter"] = OSVVerificationAdapter()
        self._instances["ast_sast_adapter"] = ASTSecurityVisitorAdapter()
        self._instances["secret_scanner_adapter"] = SecretScannerAdapter()
        self._instances["openapi_dast_adapter"] = OpenAPIDASTProbeAdapter()
        self._instances["header_auditor_adapter"] = SecurityHeaderAuditorAdapter()

    def get_adapter_for_requirement(self, asvs_id: str) -> Optional[BaseVerificationAdapter]:
        """Resolves the primary verification adapter for a given ASVS requirement ID."""
        adapter_cls = self.REQUIREMENT_ADAPTER_MAP.get(asvs_id)
        if not adapter_cls:
            return None

        for instance in self._instances.values():
            if isinstance(instance, adapter_cls):
                return instance

        # Instantiate if not found
        inst = adapter_cls()
        self._instances[inst.name] = inst
        return inst

    def get_adapter_by_name(self, name: str) -> Optional[BaseVerificationAdapter]:
        return self._instances.get(name)

    def list_adapters(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": a.name,
                "version": a.version,
                "state": a.state.value,
                "ruleset_version": a.ruleset_version
            }
            for a in self._instances.values()
        ]

    def verify_requirement(
        self,
        asvs_id: str,
        target_context: Dict[str, Any],
        run_id: str
    ) -> VerificationResult:
        """Dispatches verification of an ASVS requirement to its assigned adapter."""
        adapter = self.get_adapter_for_requirement(asvs_id)
        if not adapter:
            # Unsupported requirement
            from verifier.contracts import VerificationCapability, ApplicabilityStatus, Severity
            return VerificationResult(
                verification_id=f"VERIF-UNSUP-{run_id}-{asvs_id}",
                run_id=run_id,
                target_id=target_context.get("target_id", "unknown_target"),
                target_version=target_context.get("target_version", "1.0.0"),
                asvs_id=asvs_id,
                test_id="TEST-UNSUPPORTED-01",
                capability=VerificationCapability.NOT_SUPPORTED,
                applicability=ApplicabilityStatus.PENDING_DETERMINATION,
                status=VerificationStatus.UNVERIFIABLE,
                severity=Severity.LOW,
                policy_mandatory=False,
                adapter_name="core_dispatch",
                adapter_version="1.0.0",
                adapter_state=AdapterState.PRODUCTION_VALIDATED,
                execution_status="COMPLETE",
                reason=f"No automated adapter currently mapped to {asvs_id}. Manual review required.",
                expected_behavior={"adapter_mapped": True},
                observed_behavior={"adapter_mapped": False}
            )

        return adapter.execute_verification(asvs_id, target_context, run_id)
