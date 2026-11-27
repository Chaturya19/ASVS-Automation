"""
CYBER-64: Base Verification Adapter Interface
Software Modelling & DevOps Specialization

Every adapter must implement this contract, track its maturity lifecycle,
and report complete execution metadata.
"""

from abc import ABC, abstractmethod
from typing import Dict, Any
from verifier.contracts import (
    VerificationResult,
    AdapterState
)


class BaseVerificationAdapter(ABC):
    """Abstract base class for all ASVS security adapters."""

    def __init__(
        self,
        name: str,
        version: str = "1.0.0",
        state: AdapterState = AdapterState.PRODUCTION_VALIDATED,
        ruleset_version: str = "1.0.0"
    ):
        self.name = name
        self.version = version
        self.state = state
        self.ruleset_version = ruleset_version

    @abstractmethod
    def execute_verification(
        self,
        asvs_id: str,
        target_context: Dict[str, Any],
        run_id: str
    ) -> VerificationResult:
        """
        Executes real verification against the target.
        Must return a complete VerificationResult.
        """
        pass
