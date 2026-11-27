"""
CYBER-64: Graded Requirement Registry
Software Modelling & DevOps Specialization
Machine-readable registry parser, validator, and categorization engine.
"""

import json
from pathlib import Path
from typing import Dict, List, Optional
from verifier.core.models import Requirement, VerificationType


class RequirementRegistry:
    """
    Authoritative catalog of security verification requirements against graded standard.
    Enforces required metadata, automatable flags, and oracle associations.
    """

    def __init__(self, requirements_path: Optional[str] = None):
        self.requirements_path = Path(requirements_path) if requirements_path else (
            Path(__file__).resolve().parent.parent.parent / "requirements" / "requirements.json"
        )
        self.metadata: Dict[str, str] = {}
        self.requirements: Dict[str, Requirement] = {}
        self._load()

    def _load(self) -> None:
        if not self.requirements_path.exists():
            raise FileNotFoundError(f"Requirements file not found at: {self.requirements_path}")

        with open(self.requirements_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        self.metadata = data.get("standard_metadata", {})
        req_list = data.get("requirements", [])

        for item in req_list:
            req = Requirement.from_dict(item)
            self.requirements[req.requirement_id] = req

    def get(self, requirement_id: str) -> Optional[Requirement]:
        return self.requirements.get(requirement_id)

    def get_all(self) -> List[Requirement]:
        return list(self.requirements.values())

    def get_automatable(self) -> List[Requirement]:
        return [r for r in self.requirements.values() if r.automatable]

    def get_unautomatable(self) -> List[Requirement]:
        return [r for r in self.requirements.values() if not r.automatable]

    def get_by_level(self, level: str) -> List[Requirement]:
        return [r for r in self.requirements.values() if r.asvs_level == level]

    def get_by_type(self, vtype: VerificationType) -> List[Requirement]:
        return [r for r in self.requirements.values() if r.verification_type == vtype]

    def count(self) -> int:
        return len(self.requirements)

    def count_automatable(self) -> int:
        return len(self.get_automatable())

    def get_automatable_ratio(self) -> float:
        """Returns the ratio of automatable requirements to total requirements (0.0 to 1.0)."""
        total = self.count()
        if total == 0:
            return 0.0
        return self.count_automatable() / total
