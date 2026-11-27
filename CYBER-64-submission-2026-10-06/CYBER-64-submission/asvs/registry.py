"""
CYBER-64: ASVS v5.0.0 Dynamic Registry & Checksum Validator
Software Modelling & DevOps Specialization

Loads the pinned official ASVS v5.0.0 catalog, enforces cryptographic checksum validation,
and dynamically calculates catalog metrics without hardcoded values.
"""

import json
import hashlib
from pathlib import Path
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field


class CatalogIntegrityError(Exception):
    """Raised when the ASVS catalog checksum fails to match the pinned published digest."""
    pass


class ASVSRequirement(BaseModel):
    canonical_id: str
    asvs_version: str = "5.0.0"
    chapter_id: str
    chapter_name: str
    section_id: str
    section_name: str
    requirement_id: str
    requirement_text: str
    asvs_level: str
    cwe_ids: List[int] = Field(default_factory=list)
    verification_capability: str
    verification_method: str
    supported_target_types: List[str] = Field(default_factory=list)
    known_limitations: str = ""


class ASVSRegistry:
    """
    Authoritative ASVS v5.0.0 Catalog Registry.
    Validates catalog integrity against pinned published checksum on startup.
    """

    def __init__(self, catalog_dir: Optional[str] = None):
        root = Path(__file__).resolve().parent
        self.catalog_dir = Path(catalog_dir) if catalog_dir else (root / "versions" / "5.0.0")
        self.req_file = self.catalog_dir / "requirements.json"
        self.checksum_file = self.catalog_dir / "checksum.txt"
        self.meta_file = self.catalog_dir / "metadata.json"

        self.metadata: Dict[str, Any] = {}
        self.chapters: List[Dict[str, str]] = []
        self.requirements: Dict[str, ASVSRequirement] = {}

        self._validate_and_load()

    def _validate_and_load(self) -> None:
        if not self.req_file.exists():
            raise FileNotFoundError(f"ASVS requirements file not found: {self.req_file}")
        if not self.checksum_file.exists():
            raise FileNotFoundError(f"ASVS checksum file not found: {self.checksum_file}")

        # 1. Cryptographic Checksum Validation (Fail-Closed)
        expected_checksum = self.checksum_file.read_text(encoding="utf-8").strip()
        actual_content = self.req_file.read_text(encoding="utf-8")
        computed_checksum = hashlib.sha256(actual_content.encode("utf-8")).hexdigest()

        if computed_checksum.lower() != expected_checksum.lower():
            raise CatalogIntegrityError(
                f"ASVS Catalog Checksum Mismatch! Expected: {expected_checksum}, Computed: {computed_checksum}. "
                "Catalog file has been tampered with or corrupted. Failing closed."
            )

        # 2. Parse Catalog Data
        data = json.loads(actual_content)
        self.chapters = data.get("chapters", [])
        for r_data in data.get("requirements", []):
            req = ASVSRequirement(**r_data)
            self.requirements[req.canonical_id] = req

        # 3. Load Metadata
        if self.meta_file.exists():
            self.metadata = json.loads(self.meta_file.read_text(encoding="utf-8"))

    def get(self, canonical_id: str) -> Optional[ASVSRequirement]:
        """Retrieves requirement by canonical ID (e.g. 'v5.0.0-1.1.1')."""
        return self.requirements.get(canonical_id)

    def get_by_asvs_id(self, req_id: str) -> Optional[ASVSRequirement]:
        """Lookup by short ASVS ID (e.g. '1.1.1' or 'v5.0.0-1.1.1')."""
        if req_id in self.requirements:
            return self.requirements[req_id]
        canonical = f"v5.0.0-{req_id}"
        return self.requirements.get(canonical)

    def list_all(self) -> List[ASVSRequirement]:
        return list(self.requirements.values())

    def filter(
        self,
        level: Optional[str] = None,
        chapter_id: Optional[str] = None,
        capability: Optional[str] = None
    ) -> List[ASVSRequirement]:
        res = list(self.requirements.values())
        if level:
            res = [r for r in res if r.asvs_level == level.upper()]
        if chapter_id:
            res = [r for r in res if r.chapter_id == chapter_id.upper()]
        if capability:
            res = [r for r in res if r.verification_capability == capability.upper()]
        return res

    def get_statistics(self) -> Dict[str, Any]:
        """Dynamically computes all catalog statistics without hardcoded values."""
        levels = {}
        for r in self.requirements.values():
            levels[r.asvs_level] = levels.get(r.asvs_level, 0) + 1

        capabilities = {}
        for r in self.requirements.values():
            capabilities[r.verification_capability] = capabilities.get(r.verification_capability, 0) + 1

        return {
            "catalog_version": "5.0.0",
            "total_requirements": len(self.requirements),
            "total_chapters": len(self.chapters),
            "by_level": levels,
            "by_capability": capabilities,
            "checksum_sha256": self.metadata.get("checksum_sha256", ""),
            "integrity_verified": True
        }

    def load_requirements(self, version: str = "5.0.0") -> Dict[str, ASVSRequirement]:
        """Loads and returns catalog requirements dictionary."""
        return self.requirements

    def verify_checksum(self, version: str = "5.0.0", expected_hash: Optional[str] = None) -> bool:
        """Verifies catalog file against expected SHA-256 digest."""
        actual_content = self.req_file.read_text(encoding="utf-8")
        computed = hashlib.sha256(actual_content.encode("utf-8")).hexdigest()
        exp = expected_hash or self.checksum_file.read_text(encoding="utf-8").strip()
        if computed.lower() != exp.lower():
            raise CatalogIntegrityError(f"Checksum mismatch: expected {exp}, computed {computed}")
        return True

