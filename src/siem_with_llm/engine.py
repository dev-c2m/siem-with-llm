"""Judge: enrich -> prompt -> ask the questions (alerts in parallel) -> policy.

With batch_questions, an alert's questions go in one request and the model answers them in order;
otherwise each question is its own request whose answer is the first token.
"""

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
from .models import Alert, Enrichment, Judgment, ProbeResult
from .policy import POLICY_VERSION, PolicyConfig, decide, skipped_questions
from .prompt import RENDER_VERSION, build_batched_messages, build_messages, render_alert
from .questions import Question, QuestionPack

_ACTION_ONLY_SETTINGS = frozenset({"auto_close_min_confidence", "review_sample_rate"})


@dataclasses.dataclass(frozen=True)
class PromptPlan:
    """What the judge asks the LLM about one alert: the rendered alert and the questions, in pack order."""

    alert: Alert
    enrichment: Enrichment
    text: str
    questions: tuple[Question, ...]
    skipped: tuple[str, ...]  # keys of pack questions not asked, because the policy would ignore them


def plan_prompts(alerts: Sequence[Alert], pack: QuestionPack, enricher: Enricher, policy: PolicyConfig,
                 src_count_for: Callable[[Alert], int] | None = None) -> list[PromptPlan]:
    plans = []
    for a in alerts:
        enr = enricher.enrich(a, src_alert_count=src_count_for(a) if src_count_for else None)
        skip = skipped_questions(a, policy)
        plans.append(PromptPlan(alert=a, enrichment=enr, text=render_alert(a, enr),
                                questions=tuple(q for q in pack.questions if q.key not in skip),
                                skipped=tuple(q.key for q in pack.questions if q.key in skip)))
    return plans


class Judge:
    def __init__(self, pack: QuestionPack, backend: LLMBackend, enricher: Enricher, policy: PolicyConfig,
                 concurrency: int = 4, rng: random.Random | None = None, batch_questions: bool = False):
        if concurrency < 1:
            raise ValueError("concurrency must be at least 1")
        self.pack = pack
        self.backend = backend
        self.enricher = enricher
        self.policy = policy
        self.concurrency = concurrency
        self.rng = rng or random.Random()
        self.batch_questions = batch_questions

    @functools.cached_property
    def config_digest(self) -> str:
        """Short hash of everything besides the model that changes verdicts: pack, prompt layout (including
        whether questions are batched), policy logic (POLICY_VERSION) and policy settings.

        The auto-close threshold and review sample rate are left out: they change actions, not verdicts.
        """
        policy = {k: v for k, v in dataclasses.asdict(self.policy).items() if k not in _ACTION_ONLY_SETTINGS}
        layout: dict = {"pack": dataclasses.asdict(self.pack), "render": RENDER_VERSION,
                        "policy_version": POLICY_VERSION, "policy": policy}
        if self.batch_questions:  # only when on, so per-question judgments keep the digest they had
            layout["batch_questions"] = True
        blob = json.dumps(layout, sort_keys=True, default=str)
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

    def _ask_together(self, alert_text: str, questions: Sequence[Question]) -> dict[str, tuple]:
        if not questions:
            return {}
        start = time.perf_counter()
        try:
            results = list(self.backend.probe_many(build_batched_messages(self.pack, alert_text, questions),
                                                   len(questions)))
        except Exception as e:  # noqa: BLE001 - a backend bug becomes unusable answers, not a crash
            results = [ProbeResult(p_yes=None, coverage=0.0, latency_ms=0.0,
                                   error=f"{type(e).__name__}: {e}")] * len(questions)
        if len(results) != len(questions):  # a backend that broke its contract: no answer is trustworthy
            results = [ProbeResult(p_yes=None, coverage=0.0, latency_ms=0.0,
                                   error=f"expected {len(questions)} answers, got {len(results)}")] * len(questions)
        end = time.perf_counter()
        return {q.key: (r, start, end) for q, r in zip(questions, results)}

    def judge(self, alerts: Sequence[Alert], mode_for: Callable[[Alert], str] = lambda a: "observe",
              src_count_for: Callable[[Alert], int] | None = None) -> list[Judgment]:
        planned = plan_prompts(alerts, self.pack, self.enricher, self.policy, src_count_for)
        plans = [(p.text, p.questions) for p in planned]
        with ThreadPoolExecutor(max_workers=self.concurrency) as ex:
            if self.batch_questions:  # one request per alert
                futures = [ex.submit(self._ask_together, text, qs) for text, qs in plans]
                done = [f.result() for f in futures]
            elif len(plans) >= self.concurrency:
                # One worker per alert, its questions back to back: the server can reuse that alert's prompt
                # (measured +10% on the lab set). Alerts still run in parallel.
                futures = [ex.submit(self._ask_in_a_row, text, qs) for text, qs in plans]
                done = [f.result() for f in futures]
            else:  # fewer alerts than workers: spread the questions so latency stays low
                per_q = [{q.key: ex.submit(self._probe, build_messages(self.pack, text, q)) for q in qs}
                         for text, qs in plans]
                done = [{k: f.result() for k, f in fs.items()} for fs in per_q]

        out: list[Judgment] = []
        for p, results in zip(planned, done):
            alert, enr = p.alert, p.enrichment
            probes = {k: r for k, (r, _, _) in results.items()}
            starts = [s for _, s, _ in results.values()]
            ends = [e for _, _, e in results.values()]
            latency_ms = (max(ends) - min(starts)) * 1000 if results else 0.0
            decision = decide(probes, alert, enr, self.policy, mode_for(alert), self.rng)
            out.append(Judgment(alert=alert, enrichment=enr, probes=probes, decision=decision,
                                latency_ms=latency_ms, model=self.backend.model_name))
        return out
