from __future__ import annotations

from typing import Protocol

from ..models import ProbeResult


class LLMBackend(Protocol):
    """Sends one Yes/No question and returns P(Yes). Never raises: failures come back with `error` set."""

    model_name: str

    def probe(self, messages: list[dict]) -> ProbeResult: ...
