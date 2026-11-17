from __future__ import annotations

from typing import Protocol

from ..models import ProbeResult


class LLMBackend(Protocol):
    """Yes/No 질문 하나를 보내고 P(Yes)를 받는다. 실패해도 예외를 던지지 않고 error를 채워 돌려준다."""

    model_name: str

    def probe(self, messages: list[dict]) -> ProbeResult: ...
