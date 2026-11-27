"""
CYBER-64: Fixture Isolation & Production Cleanliness Tests
Software Modelling & DevOps Specialization

Tests:
  - REG-22: Test fixtures are isolated from production modules (AC-V)
"""

from pathlib import Path


def test_reg22_test_fixtures_isolated_from_prod():
    """REG-22: All test fixtures and seeded test endpoints must reside exclusively in tests/fixtures/."""
    root_dir = Path(__file__).resolve().parent.parent
    fixtures_dir = root_dir / "tests" / "fixtures"

    assert fixtures_dir.exists(), "tests/fixtures directory must exist."

    # Verify that target_service in fixtures has explicit quarantine header
    target_fixture = fixtures_dir / "workloads" / "target_service.py"
    if target_fixture.exists():
        content = target_fixture.read_text(encoding="utf-8")
        assert "TEST FIXTURE ONLY" in content, "Test workload fixture must bear TEST FIXTURE ONLY disclaimer."

    # Verify production packages (verifier, asvs, backend, database) contain zero test fixtures
    production_dirs = [root_dir / "verifier", root_dir / "asvs", root_dir / "backend", root_dir / "database"]
    for pdir in production_dirs:
        if not pdir.exists():
            continue
        for p in pdir.rglob("*.py"):
            assert "fixture" not in p.name.lower(), f"Found fixture file in production package: {p}"
