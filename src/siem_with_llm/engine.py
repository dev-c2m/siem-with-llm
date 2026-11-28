"""Judge: enrich -> prompt -> ask the questions (alerts in parallel) -> policy."""

from __future__ import annotations

import dataclasses
import functools
import hashlib
import json
import random
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor

from .backends.base import LLMBackend
from .enrich import Enricher
from .models import Alert, Judgment, ProbeResult
from .policy import PolicyConfig, decide, skipped_questions
from .prompt import RENDER_VERSION, build_messages, render_alert
from .questions import Question, QuestionPack

_ACTION_ONLY_SETTINGS = frozenset({"auto_close_min_confidence", "review_sample_rate"})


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

    @functools.cached_property
    def config_digest(self) -> str:
        """Short hash of everything besides the model that changes verdicts: pack, prompt layout, policy.

        The auto-close threshold and review sample rate are left out: they change actions, not verdicts.
        """
        policy = {k: v for k, v in dataclasses.asdict(self.policy).items() if k not in _ACTION_ONLY_SETTINGS}
        blob = json.dumps({"pack": dataclasses.asdict(self.pack), "render": RENDER_VERSION, "policy": policy},
                          sort_keys=True, default=str)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:12]

    @property
    def version(self) -> str:
        """model|pack@version|config_digest, saved with each judgment."""
        return f"{self.backend.model_name}|{self.pack.name}@{self.pack.version}|{self.config_digest}"

    def _probe(self, messages: list[dict]) -> tuple[ProbeResult, float, float]:
        start = time.perf_counter()
        try:
            r = self.backend.probe(messages)
        except Exception as e:  # noqa: BLE001 - a backend bug becomes an unusable answer, not a crash
            r = ProbeResult(p_yes=None, coverage=0.0, latency_ms=0.0, error=f"{type(e).__name__}: {e}")
        return r, start, time.perf_counter()

    def _ask_in_a_row(self, alert_text: str, questions: Sequence[Question]) -> dict[str, tuple]:
        return {q.key: self._probe(build_messages(self.pack, alert_text, q)) for q in questions}

    def judge(self, alerts: Sequence[Alert], mode_for: Callable[[Alert], str] = lambda a: "observe",
              src_count_for: Callable[[Alert], int] | None = None) -> list[Judgment]:
        enriched = [(a, self.enricher.enrich(a, src_alert_count=src_count_for(a) if src_count_for else None))
                    for a in alerts]
        plans = []
        for a, enr in enriched:
            skip = skipped_questions(a, self.policy)
            plans.append((render_alert(a, enr), [q for q in self.pack.questions if q.key not in skip]))
        with ThreadPoolExecutor(max_workers=self.concurrency) as ex:
            if len(plans) >= self.concurrency:
                # One worker per alert, its questions back to back: the server can reuse that alert's prompt
                # (measured +10% on the lab set). Alerts still run in parallel.
                futures = [ex.submit(self._ask_in_a_row, text, qs) for text, qs in plans]
                done = [f.result() for f in futures]
            else:  # fewer alerts than workers: spread the questions so latency stays low
                per_q = [{q.key: ex.submit(self._probe, build_messages(self.pack, text, q)) for q in qs}
                         for text, qs in plans]
                done = [{k: f.result() for k, f in fs.items()} for fs in per_q]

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
