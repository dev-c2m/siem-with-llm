"""Test backend: a function from messages to P(Yes), or to a list of P(Yes) for questions asked together."""

from __future__ import annotations

from typing import Callable

from ..models import NO_YES_NO_ERROR, ProbeResult


class FakeBackend:
    def __init__(self, answer: Callable[[list[dict]], float], model_name: str = "fake"):
        self._answer = answer
        self.model_name = model_name

    def probe(self, messages: list[dict]) -> ProbeResult:
        try:
            p = self._answer(messages)
        except Exception as e:  # noqa: BLE001 - simulates a server failure
            return self._failed(e)
        return ProbeResult(p_yes=p, coverage=1.0, latency_ms=0.0)

    def probe_many(self, messages: list[dict], n: int) -> list[ProbeResult]:
        """A list answer gives one P(Yes) per question (a short list leaves the rest unanswered);
        a single number answers every question."""
        try:
            p = self._answer(messages)
        except Exception as e:  # noqa: BLE001 - simulates a server failure
            return [self._failed(e)] * n
        ps = list(p) if isinstance(p, (list, tuple)) else [p] * n
        out = [ProbeResult(p_yes=x, coverage=1.0, latency_ms=0.0) for x in ps[:n]]
        missing = ProbeResult(p_yes=None, coverage=0.0, latency_ms=0.0, error=NO_YES_NO_ERROR)
        return out + [missing] * (n - len(out))

    @staticmethod
    def _failed(e: Exception) -> ProbeResult:
        # OSError (e.g. ConnectionRefusedError) stands for an unreachable server.
        return ProbeResult(p_yes=None, coverage=0.0, latency_ms=0.0, error=str(e), retryable=isinstance(e, OSError))
