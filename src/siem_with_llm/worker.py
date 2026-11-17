"""큐 워커: 수신 큐에서 이벤트를 꺼내 판정하고, 저장하고, 출력으로 내보낸다."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from datetime import datetime, timezone

from .engine import Judge
from .mapping import Mapping, normalize
from .metrics import Counters
from .models import Alert
from .modes import RuleModes
from .outputs import OutputSink, output_record
from .store import JudgmentRecord, QueuedEvent, Store

log = logging.getLogger(__name__)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Worker:
    def __init__(self, store: Store, judge: Judge, mappings: dict[str, Mapping], modes: RuleModes,
                 sinks: list[OutputSink], counters: Counters, batch_size: int = 8, max_age_s: int = 600,
                 now: Callable[[], datetime] = _utcnow):
        self.store = store
        self.judge = judge
        self.mappings = mappings
        self.modes = modes
        self.sinks = sinks
        self.counters = counters
        self.batch_size = batch_size
        self.max_age_s = max_age_s
        self.now = now

    def _emit(self, rec: JudgmentRecord) -> None:
        out = output_record(rec)
        for sink in self.sinks:
            try:
                sink.write(out)
            except Exception as e:  # noqa: BLE001 - 출력 하나가 실패해도 다른 출력과 판정은 지킨다
                self.counters.add("output_errors")
                log.warning("출력 실패: sink=%s source=%s event_id=%s (%s)",
                            sink.name, rec.source, rec.event_id, type(e).__name__)

    def _unjudged(self, q: QueuedEvent, now: datetime) -> None:
        rec = JudgmentRecord(q.source, q.event_id, q.rule_id, "unjudged", 0.0, "none", 0,
                             self.modes.mode_for(q.source, q.rule_id), {}, self.judge.backend.model_name,
                             0.0, now)
        self.store.save_judgment(rec)
        self.counters.add("unjudged")
        self._emit(rec)

    def process_once(self) -> int:
        batch = self.store.claim_batch(self.batch_size)
        if not batch:
            return 0
        now = self.now()
        todo: list[tuple[QueuedEvent, Alert]] = []
        for q in batch:
            mapping = self.mappings.get(q.source)
            if (now - q.received_at).total_seconds() > self.max_age_s or mapping is None:
                self._unjudged(q, now)
                continue
            try:
                alert = normalize(q.raw, mapping)
            except Exception as e:  # noqa: BLE001 - 매핑할 수 없는 이벤트는 판정하지 않고 넘긴다
                log.warning("매핑 실패: source=%s event_id=%s (%s)", q.source, q.event_id, type(e).__name__)
                self._unjudged(q, now)
                continue
            todo.append((q, alert))

        if todo:
            source_of = {id(alert): q.source for q, alert in todo}
            judgments = self.judge.judge(
                [alert for _, alert in todo],
                mode_for=lambda a: self.modes.mode_for(source_of[id(a)], a.rule_id))
            judged_at = self.now()
            for (q, alert), j in zip(todo, judgments):
                d = j.decision
                rec = JudgmentRecord(
                    source=q.source, event_id=q.event_id, rule_id=alert.rule_id, verdict=d.verdict,
                    confidence=d.confidence, ai_action=d.ai_action, risk_score=d.risk_score,
                    mode=self.modes.mode_for(q.source, alert.rule_id),
                    probs={k: p.p_yes for k, p in j.probes.items()}, model=j.model,
                    latency_ms=j.latency_ms, judged_at=judged_at)
                self.store.save_judgment(rec)
                self.counters.add_judged(d.verdict, j.latency_ms)
                self._emit(rec)
        return len(batch)

    def run(self, stop: threading.Event, idle_s: float = 0.2) -> None:
        while not stop.is_set():
            try:
                n = self.process_once()
            except Exception:  # noqa: BLE001 - 워커는 죽지 않고 잠시 쉬었다가 계속
                log.exception("워커 처리 중 오류")
                stop.wait(1.0)
                continue
            if n == 0:
                stop.wait(idle_s)
