"""
Kubernetes manifest validation tests (cluster-independent).

The distributed recoverable operating form is defined by k8s/ manifests;
scripts/validate_k8s.py statically enforces probes, resources, hardening,
references, and the SSRF egress guard. These tests bind that validator into
the CI test suite (static checks only — no cluster or kubectl required).
"""

from scripts.validate_k8s import STATUS_FAIL, STATUS_PASS, run_validation


def _results():
    return run_validation(include_kubectl=False)


def test_all_static_k8s_checks_pass():
    failures = [r for r in _results() if r.status == STATUS_FAIL]
    assert not failures, "; ".join(f"{r.name}: {r.detail}" for r in failures)


def test_expected_workload_shape():
    results = {r.name: r for r in _results()}
    assert results["deployment.probes"].status == STATUS_PASS
    assert results["deployment.hardening"].status == STATUS_PASS
    assert results["network.egress-guard"].status == STATUS_PASS


def test_parser_fails_closed_on_missing_dir(tmp_path):
    results = run_validation(include_kubectl=False, k8s_dir=tmp_path / "does-not-exist")
    assert len(results) == 1
    assert results[0].status == STATUS_FAIL
