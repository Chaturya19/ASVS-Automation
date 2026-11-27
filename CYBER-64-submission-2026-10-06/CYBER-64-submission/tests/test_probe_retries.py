"""
NFR-4: Bounded, idempotency-safe probe retries.

Verifies that transient transport failures on idempotent probes (GET/HEAD/
OPTIONS) are retried within a bounded budget (CYBER64_PROBE_RETRIES, default 2,
range 0..5), that non-idempotent POST probes are never retried, that
non-transient errors are never retried, and that every retry is observable via
the metrics registry (no silent loss or duplication).
"""

import httpx

from core.observability import render_metrics
from verifier.dynamic_analyzer import DynamicSecurityAnalyzer


class FlakyClient:
    """Fails the first N calls with a transport error, then succeeds."""

    def __init__(self, failures: int, error: Exception = None):
        self.failures = failures
        self.error = error or httpx.ConnectError("connection reset")
        self.calls = []

    def _handle(self, method: str, path: str, **kwargs):
        self.calls.append((method, path))
        if len(self.calls) <= self.failures:
            raise self.error
        return httpx.Response(200, request=httpx.Request(method, "http://probe.local" + path))

    def get(self, path, **kwargs):
        return self._handle("GET", path, **kwargs)

    def post(self, path, **kwargs):
        return self._handle("POST", path, **kwargs)

    def options(self, path, **kwargs):
        return self._handle("OPTIONS", path, **kwargs)

    def request(self, method, path, **kwargs):
        return self._handle(method, path, **kwargs)


def _analyzer(client: FlakyClient) -> DynamicSecurityAnalyzer:
    return DynamicSecurityAnalyzer(client)


def test_get_transient_error_retried_within_budget(monkeypatch):
    monkeypatch.setenv("CYBER64_PROBE_RETRIES", "2")
    analyzer = _analyzer(FlakyClient(failures=1))
    response = analyzer._probe_safe("/api/health")
    assert response is not None
    assert response.status_code == 200
    assert len(analyzer.client.calls) == 2


def test_get_retries_are_bounded(monkeypatch):
    monkeypatch.setenv("CYBER64_PROBE_RETRIES", "2")
    analyzer = _analyzer(FlakyClient(failures=99))
    assert analyzer._probe_safe("/api/health") is None
    assert len(analyzer.client.calls) == 3  # 1 initial + 2 bounded retries


def test_post_is_never_retried(monkeypatch):
    monkeypatch.setenv("CYBER64_PROBE_RETRIES", "2")
    analyzer = _analyzer(FlakyClient(failures=1))
    assert analyzer._probe_safe("/api/v1/auth", method="POST") is None
    assert len(analyzer.client.calls) == 1


def test_non_transient_error_not_retried(monkeypatch):
    monkeypatch.setenv("CYBER64_PROBE_RETRIES", "2")
    analyzer = _analyzer(FlakyClient(failures=1, error=ValueError("not a transport error")))
    assert analyzer._probe_safe("/api/health") is None
    assert len(analyzer.client.calls) == 1


def test_retry_budget_env_bounds(monkeypatch):
    monkeypatch.setenv("CYBER64_PROBE_RETRIES", "99")
    assert DynamicSecurityAnalyzer._probe_retry_budget() == 5
    monkeypatch.setenv("CYBER64_PROBE_RETRIES", "-3")
    assert DynamicSecurityAnalyzer._probe_retry_budget() == 0
    monkeypatch.setenv("CYBER64_PROBE_RETRIES", "garbage")
    assert DynamicSecurityAnalyzer._probe_retry_budget() == 2
    monkeypatch.delenv("CYBER64_PROBE_RETRIES", raising=False)
    assert DynamicSecurityAnalyzer._probe_retry_budget() == 2


def test_retries_are_observable_in_metrics(monkeypatch):
    monkeypatch.setenv("CYBER64_PROBE_RETRIES", "1")
    analyzer = _analyzer(FlakyClient(failures=1))
    analyzer._probe_safe("/api/health")
    assert "cyber64_probe_retries_total" in render_metrics()
