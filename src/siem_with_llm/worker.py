"""Queue worker: takes events from the ingest queue, judges, saves and emits them.

When the queue backs up, higher rule levels are judged first; within a level, source IPs take turns and
the newest alerts go first, so one noisy source cannot bury the others. Alerts older than max_age_s are
recorded as unjudged without the LLM: a late verdict on an old alert matters less to the SOC than a fresh one.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from .engine import Judge
from .feedback import demote_if_missed_tp
from .mapping import SCOPE_SEP, Mapping, normalize
from .metrics import Counters
from .models import DEFAULT_VERDICT_LABELS, Alert
from .modes import RuleModes
from .outputs import OutputSink, output_record
from .store import JudgmentRecord, QueuedEvent, Store

log = logging.getLogger(__name__)

UNKNOWN_MODEL = "unknown"  # what the backend reports when the LLM server did not say its model name
LLM_RETRY_S = (1, 2, 5, 10, 30, 60)  # wait after a batch the LLM server did not answer
STILL_FAILING_LOG_S = 60
STALE_SWEEP = 1000  # stale events marked unjudged per pass; cheap because no LLM call
PRUNE_EVERY_S = 86400
SRC_KEEP_S = 3600  # a finished event's source IP and time are kept this long, to count its neighbours
SRC_CLEAR_EVERY_S = 300


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Worker:
    def __init__(self, store: Store, judge: Judge, mappings: dict[str, Mapping], modes: RuleModes,
                 sinks: list[OutputSink], counters: Counters, batch_size: int = 8, max_age_s: int = 600,
                 now: Callable[[], datetime] = _utcnow,
                 verdict_labels: dict[str, str] = DEFAULT_VERDICT_LABELS, retention_days: int = 0,
                 monotonic: Callable[[], float] = time.monotonic):
        self.store = store
        self.judge = judge
        self.mappings = mappings
        self.modes = modes
        self.sinks = sinks
        self.counters = counters
        self.batch_size = batch_size
        self.max_age_s = max_age_s
        self.now = now
        self.verdict_labels = verdict_labels
        self.retention_days = retention_days
        self.monotonic = monotonic
        self._next_prune: float | None = None  # None: prune on the first pass
        self._next_src_clear: float | None = None
        self._checked_version: str | None = None
        self.llm_up: bool | None = None  # None until the LLM has been asked
        self._llm_failures = 0
        self._llm_retry_at = 0.0
        self._llm_logged_at = 0.0
        self.last_pass_at = monotonic()

    def _emit(self, rec: JudgmentRecord) -> None:
        out = output_record(rec, self.verdict_labels)
        for sink in self.sinks:
            try:
                sink.write(out)
            except Exception as e:  # noqa: BLE001 - one failing sink must not lose the others or the judgment
                self.counters.add("output_errors")
                log.warning("output failed: sink=%s source=%s event_id=%s (%s)",
                            sink.name, rec.source, rec.event_id, type(e).__name__)

    def _save(self, rec: JudgmentRecord, q: QueuedEvent, in_flight: set[int]) -> None:
        self.store.save_judgment(rec)
        in_flight.discard(q.row_id)
        # Feedback may have arrived before the judgment; check for a missed true positive now.
        try:
            label = self.store.feedback_label(rec.source, rec.event_id) or self._early_bare_label(rec)
            if label:
                demote_if_missed_tp(self.modes, rec.source, rec.rule_id, rec.event_id, rec.verdict, label,
                                    self.now())
        except Exception:  # noqa: BLE001 - the judgment is saved and must still be emitted
            log.exception("auto-demote check failed: source=%s rule_id=%s event_id=%s",
                          rec.source, rec.rule_id, rec.event_id)

    def _early_bare_label(self, rec: JudgmentRecord) -> str | None:
        """Feedback that came before the judgment under the bare id (without @scope) moves to the full id."""
        mapping = self.mappings.get(rec.source)
        if not (mapping and mapping.event_id_scope and SCOPE_SEP in rec.event_id):
            return None
        bare = rec.event_id.partition(SCOPE_SEP)[0]
        label = self.store.feedback_label(rec.source, bare)
        if label:
            self.store.rekey_feedback(rec.source, bare, rec.event_id)
        return label

    def _alert_time(self, q: QueuedEvent) -> datetime | None:
        mapping = self.mappings.get(q.source)
        try:
            return normalize(q.raw, mapping).timestamp if mapping else None
        except Exception:  # noqa: BLE001 - an unmappable event simply has no known time
            return None

    def _unjudged(self, q: QueuedEvent, now: datetime, in_flight: set[int], case: str, why: str) -> None:
        """`case` names it for metrics and policy_rule; `why` says it to a human in the record's reason."""
        rec = JudgmentRecord(q.source, q.event_id, q.rule_id, "unjudged", 0.0, "none", 0,
                             self.modes.mode_for(q.source, q.rule_id), {}, self.judge.backend.model_name,
                             0.0, now, self._alert_time(q), self.judge.version, policy_rule=case,
                             reason=f"{why} -> unjudged")
        self._save(rec, q, in_flight)
        self.counters.add_unjudged(case)
        self._emit(rec)

    @property
    def _stale_why(self) -> str:
        return f"queued longer than max_age_s {self.max_age_s} s"

    def _src_count(self, q: QueuedEvent, alert: Alert) -> int:
        """Alerts from the same IP in the queue, judged or not. At least 1 (the alert itself): an event
        queued before schema 3 has no src_ip row of its own."""
        if not alert.src_ip:
            return 0
        try:
            n = self.store.src_alert_count(alert.src_ip, alert.timestamp or q.received_at,
                                           self.judge.enricher.window_s)
        except Exception as e:  # noqa: BLE001 - one alert's context must not stop the batch
            log.warning("could not count alerts of the source: source=%s event_id=%s (%s)",
                        q.source, q.event_id, type(e).__name__)
            n = 1
        return max(n, 1)

    @property
    def src_keep_s(self) -> int:
        # Long enough for any alert still young enough to judge to see its neighbours.
        return max(SRC_KEEP_S, 2 * (self.max_age_s + self.judge.enricher.window_s))

    def _maybe_clear_src(self, now: datetime) -> None:
        tick = self.monotonic()
        if self._next_src_clear is not None and tick < self._next_src_clear:
            return
        self._next_src_clear = tick + SRC_CLEAR_EVERY_S
        try:
            self.store.clear_src_before(now - timedelta(seconds=self.src_keep_s))
        except Exception:  # noqa: BLE001 - cleanup must not stop judging
            log.exception("could not clear source IPs of finished events")

    def _maybe_prune(self, now: datetime) -> None:
        if self.retention_days <= 0:
            return
        tick = self.monotonic()
        if self._next_prune is not None and tick < self._next_prune:
            return
        self._next_prune = tick + PRUNE_EVERY_S
        try:
            counts = self.store.prune(now - timedelta(days=self.retention_days))
        except Exception:  # noqa: BLE001 - cleanup must not stop judging
            log.exception("could not delete old records")
            return
        if any(counts.values()):
            log.info("deleted records older than %d days: %d events, %d judgments",
                     self.retention_days, counts["events"], counts["judgments"])

    def _llm_failed(self, n: int, error: str) -> None:
        tick = self.monotonic()
        delay = LLM_RETRY_S[min(self._llm_failures, len(LLM_RETRY_S) - 1)]
        self._llm_retry_at = tick + delay
        self.counters.add("llm_errors", n)
        if self._llm_failures == 0:
            log.warning("LLM server not answering (%s); %d alerts back in the queue, retrying in %ds",
                        error, n, delay)
            self._llm_logged_at = tick
        elif tick - self._llm_logged_at >= STILL_FAILING_LOG_S:
            log.warning("LLM server still failing (%s) after %d attempts; alerts wait in the queue",
                        error, self._llm_failures + 1)
            self._llm_logged_at = tick
        self._llm_failures += 1
        self.llm_up = False

    def _llm_answered(self) -> None:
        if self._llm_failures:
            log.info("LLM server answers again after %d failed attempts", self._llm_failures)
        self._llm_failures = 0
        self._llm_retry_at = 0.0
        self.llm_up = True

    def process_once(self) -> int:
        self.last_pass_at = self.monotonic()
        now = self.now()
        self._maybe_prune(now)
        self._maybe_clear_src(now)
        cutoff = now - timedelta(seconds=self.max_age_s)
        stale = self.store.claim_stale(cutoff, STALE_SWEEP)
        waiting = self.monotonic() < self._llm_retry_at
        batch = [] if waiting else self.store.claim_next(self.batch_size, received_after=cutoff)
        in_flight = {q.row_id for q in stale + batch}
        try:
            for q in stale:
                self._unjudged(q, now, in_flight, "stale", self._stale_why)
            self._judge_batch(batch, now, in_flight)
        except BaseException:
            self.store.release(sorted(in_flight))  # unsaved events go back to the queue
            raise
        return len(stale) + len(batch)

    def _check_judge(self, now: datetime) -> None:
        """Auto-closing needs feedback on the judge that makes the verdicts: a new model, question pack or
        policy puts every auto_close rule back in observe. An unknown model name only skips the model check,
        so an LLM server that is down at start does not demote anything."""
        version = self.judge.version
        if version == self._checked_version:
            return
        model, config = self.judge.backend.model_name, self.judge.config_digest
        old_model, old_config = self.store.get_meta("judge_model"), self.store.get_meta("judge_config")
        if old_config is None:
            changed = self.store.has_judgments()  # a database from before judge versions
        else:
            changed = old_config != config or (model != UNKNOWN_MODEL and old_model not in (None, model))
        if changed:
            detail = {"reason": "judge changed", "model": [old_model, model], "config": [old_config, config]}
            demoted = self.modes.demote_auto_close(now, detail)
            if demoted:
                log.warning("the judge changed (model %s -> %s, config %s -> %s); %d auto_close rules are back "
                            "in observe until they have feedback on the new judge",
                            old_model, model, old_config, config, len(demoted))
        if model != UNKNOWN_MODEL:
            self.store.set_meta("judge_model", model)
        self.store.set_meta("judge_config", config)
        self._checked_version = version

    def _judge_batch(self, batch: list[QueuedEvent], now: datetime, in_flight: set[int]) -> None:
        if batch:
            self._check_judge(now)
        todo: list[tuple[QueuedEvent, Alert, str]] = []
        for q in batch:
            mapping = self.mappings.get(q.source)
            if (now - q.received_at).total_seconds() > self.max_age_s:
                self._unjudged(q, now, in_flight, "stale", self._stale_why)
                continue
            if mapping is None:
                self._unjudged(q, now, in_flight, "no_mapping", "no mapping for this source")
                continue
            try:
                alert = normalize(q.raw, mapping)
            except Exception as e:  # noqa: BLE001 - unmappable events are recorded as unjudged
                log.warning("mapping failed: source=%s event_id=%s (%s)", q.source, q.event_id, type(e).__name__)
                # The type only: the message may quote alert values, and the reason reaches the indexer.
                self._unjudged(q, now, in_flight, "mapping_failed", f"mapping failed ({type(e).__name__})")
                continue
            # Read the mode once so the policy and the saved record always agree on it.
            todo.append((q, alert, self.modes.mode_for(q.source, alert.rule_id)))
        if not todo:
            return

        version = self.judge.version
        mode_of = {id(alert): mode for _, alert, mode in todo}
        count_of = {id(alert): self._src_count(q, alert) for q, alert, _ in todo}
        judgments = self.judge.judge([alert for _, alert, _ in todo], mode_for=lambda a: mode_of[id(a)],
                                     src_count_for=lambda a: count_of[id(a)])
        judged_at = self.now()
        retry = [(q, j) for (q, _, _), j in zip(todo, judgments) if any(p.retryable for p in j.probes.values())]
        if retry:
            self.store.release([q.row_id for q, _ in retry])
            in_flight.difference_update(q.row_id for q, _ in retry)
            first = next(p.error for p in retry[0][1].probes.values() if p.retryable)
            self._llm_failed(len(retry), first or "no answer")
        else:
            self._llm_answered()
        retried = {q.row_id for q, _ in retry}
        for (q, alert, mode), j in zip(todo, judgments):
            if q.row_id in retried:
                continue
            d = j.decision
            rec = JudgmentRecord(
                source=q.source, event_id=q.event_id, rule_id=alert.rule_id, verdict=d.verdict,
                confidence=d.confidence, ai_action=d.ai_action, risk_score=d.risk_score, mode=mode,
                probs={k: p.p_yes for k, p in j.probes.items()}, model=j.model,
                latency_ms=j.latency_ms, judged_at=judged_at, alert_time=alert.timestamp,
                judge_version=version, policy_rule=d.policy_rule or None, reason=d.reason or None)
            self._save(rec, q, in_flight)
            self.counters.add_judged(d.verdict, j.latency_ms)
            self.counters.observe_wait((judged_at - q.received_at).total_seconds())
            self._emit(rec)

    def run(self, stop: threading.Event, idle_s: float = 0.2) -> None:
        while not stop.is_set():
            try:
                n = self.process_once()
            except Exception:  # noqa: BLE001 - keep the worker alive
                log.exception("worker error")
                stop.wait(1.0)
                continue
            if n == 0:
                stop.wait(idle_s)
