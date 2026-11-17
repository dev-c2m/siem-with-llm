"""Judge: enrich -> prompt -> ask the questions in parallel -> policy."""

from __future__ import annotations

import random
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor

from .backends.base import LLMBackend
from .enrich import Enricher
from .models import Alert, Judgment, ProbeResult
from .policy import PolicyConfig, decide
from .prompt import build_messages, render_alert
from .questions import QuestionPack


class Judge:
    def __init__(self, pack: QuestionPack, backend: LLMBackend, enricher: Enricher, policy: PolicyConfig,
                 concurrency: int = 4, rng: random.Random | None = None):
        if concurrency < 1:
            raise ValueError("concurrency must be at least 1")
        self.pack = pack
        self.backend = backend
        self.enricher = enricher
        self.policy = policy
        self.concurrency = concurrency
        self.rng = rng or random.Random()

    def _probe(self, messages: list[dict]) -> tuple[ProbeResult, float, float]:
        start = time.perf_counter()
        try:
            r = self.backend.probe(messages)
        except Exception as e:  # noqa: BLE001 - a backend bug becomes an unusable answer, not a crash
            r = ProbeResult(p_yes=None, coverage=0.0, latency_ms=0.0, error=f"{type(e).__name__}: {e}")
        return r, start, time.perf_counter()

    def judge(self, alerts: Sequence[Alert],
              mode_for: Callable[[Alert], str] = lambda a: "observe") -> list[Judgment]:
        enriched = [(a, self.enricher.enrich(a)) for a in alerts]
        with ThreadPoolExecutor(max_workers=self.concurrency) as ex:
            futures = [
                {q.key: ex.submit(self._probe, build_messages(self.pack, render_alert(a, enr), q))
                 for q in self.pack.questions}
                for a, enr in enriched
            ]
            done = [{k: f.result() for k, f in fs.items()} for fs in futures]

        out: list[Judgment] = []
        for (alert, enr), results in zip(enriched, done):
            probes = {k: r for k, (r, _, _) in results.items()}
            starts = [s for _, s, _ in results.values()]
            ends = [e for _, _, e in results.values()]
            latency_ms = (max(ends) - min(starts)) * 1000 if results else 0.0
            decision = decide(probes, alert, enr, self.policy, mode_for(alert), self.rng)
            out.append(Judgment(alert=alert, enrichment=enr, probes=probes, decision=decision,
                                latency_ms=latency_ms, model=self.backend.model_name))
        return out
