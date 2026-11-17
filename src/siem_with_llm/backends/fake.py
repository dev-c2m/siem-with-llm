"""테스트용 가짜 백엔드: 메시지를 받아 P(Yes)를 돌려주는 함수를 그대로 쓴다."""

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
        except Exception as e:  # noqa: BLE001 - 가짜 서버 장애 흉내
            return ProbeResult(p_yes=None, coverage=0.0, latency_ms=0.0, error=str(e))
        return ProbeResult(p_yes=p, coverage=1.0, latency_ms=0.0)
