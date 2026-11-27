"""
CYBER-64: Static Analysis Security Testing (SAST) Regression Tests
Software Modelling & DevOps Specialization

Tests:
  - REG-09: Unreadable or corrupt source files produce ERROR (never silent PASS)
"""

from verifier.adapters.sast.ast_visitor import ASTSecurityVisitorAdapter
from verifier.contracts import VerificationStatus


def test_reg09_unreadable_file_error(tmp_path):
    """REG-09: Unreadable file in workspace produces ERROR; must never silently pass uninspected code."""
    adapter = ASTSecurityVisitorAdapter()

    # Create valid file
    valid_file = tmp_path / "valid.py"
    valid_file.write_text("print('hello world')\n", encoding="utf-8")

    # Create unparseable syntax error file
    broken_file = tmp_path / "broken.py"
    broken_file.write_text("def unclosed_func(:\n", encoding="utf-8")

    target_context = {
        "target_id": "TARGET-SRC",
        "target_version": "1.0.0",
        "workspace_path": str(tmp_path)
    }

    res = adapter.execute_verification(
        asvs_id="v5.0.0-2.1.1",
        target_context=target_context,
        run_id="run-sast-err-test"
    )

    # Invariant: Must be ERROR, not PASS or UNVERIFIABLE
    assert res.status == VerificationStatus.ERROR
    assert "unreadable or malformed" in res.reason.lower()
