"""Test backend: a function from messages to P(Yes)."""

from __future__ import annotations

from typing import Callable

from ..models import ProbeResult


class FakeBackend:
    def __init__(self, answer: Callable[[list[dict]], float], model_name: str = "fake"):
        self._answer = answer
        self.model_name = model_name

    def probe(self, messages: list[dict]) -> ProbeResult:
        try:
            p = self._answer(messages)
        except Exception as e:  # noqa: BLE001 - simulates a server failure
            # OSError (e.g. ConnectionRefusedError) stands for an unreachable server.
            return ProbeResult(p_yes=None, coverage=0.0, latency_ms=0.0, error=str(e),
                               retryable=isinstance(e, OSError))
        return ProbeResult(p_yes=p, coverage=1.0, latency_ms=0.0)
