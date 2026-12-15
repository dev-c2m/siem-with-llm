from __future__ import annotations

from typing import Protocol

from ..models import ProbeResult


class LLMBackend(Protocol):
    """Asks Yes/No questions and returns P(Yes). Never raises: failures come back with `error` set."""

    model_name: str

    def probe(self, messages: list[dict]) -> ProbeResult:
        """One question; the answer is the first token."""
        ...

    def probe_many(self, messages: list[dict], n: int) -> list[ProbeResult]:
        """n questions in one request, answered in order with one Yes or No each; always n results."""
        ...
