"""
CYBER-64: ASVS v5.0.0 Catalog & Checksum Regression Tests
Software Modelling & DevOps Specialization

Tests:
  - REG-20: SHA-256 checksum validation for pinned official catalog (AC-F)
  - REG-21: Canonical ID format adherence across all 17 chapters
"""

import pytest
import re
from asvs.registry import ASVSRegistry, CatalogIntegrityError


def test_reg20_catalog_checksum_validation():
    """REG-20: ASVS catalog loading must fail if the published SHA-256 checksum is invalid."""
    registry = ASVSRegistry()

    # 1. Normal load verifies 100% checksum match
    reqs = registry.load_requirements("5.0.0")
    assert len(reqs) > 0

    # 2. Corrupted checksum fails
    with pytest.raises(CatalogIntegrityError):
        registry.verify_checksum("5.0.0", expected_hash="0" * 64)


def test_reg21_canonical_id_format():
    """REG-21: All requirement IDs must strictly conform to official 'v5.0.0-<chapter>.<section>.<req>' format."""
    registry = ASVSRegistry()
    reqs = registry.load_requirements("5.0.0")

    pattern = re.compile(r"^v5\.0\.0-\d+\.\d+\.\d+$")

    for req_id in reqs.keys():
        assert pattern.match(req_id), f"Invalid non-canonical ASVS requirement ID: '{req_id}'"
