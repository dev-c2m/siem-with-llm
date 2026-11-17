"""큐 워커: 수신 큐에서 이벤트를 꺼내 판정하고, 저장하고, 출력으로 내보낸다.

큐가 밀렸을 때는 최신 알림을 먼저 판정한다. 받은 지 max_age_s가 지난 알림은 LLM에 보내지 않고
바로 unjudged로 기록한다 (오래된 알림에 늦게 판정을 붙이는 것보다 최신 알림이 관제에 중요하다).
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from .engine import Judge
from .evaluate import is_missed_tp
from .mapping import Mapping, normalize
from .metrics import Counters
from .models import Alert
from .modes import RuleModes
from .outputs import OutputSink, output_record
from .store import JudgmentRecord, QueuedEvent, Store

log = logging.getLogger(__name__)

STALE_SWEEP = 1000  # 한 번에 unjudged로 넘기는 오래된 이벤트 최대 수 (LLM을 안 쓰므로 많이 처리)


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

    def _save(self, rec: JudgmentRecord, q: QueuedEvent, in_flight: set[int]) -> None:
        self.store.save_judgment(rec)
        in_flight.discard(q.row_id)
        # 피드백이 판정보다 먼저 와 있었으면, 여기서 정탐 누락을 확인해 강등한다
        label = self.store.feedback_label(rec.source, rec.event_id)
        if label and is_missed_tp(rec.verdict, label):
            self.modes.auto_demote(rec.source, rec.rule_id, self.now(),
                                   {"event_id": rec.event_id, "verdict": rec.verdict, "label": label})

    def _unjudged(self, q: QueuedEvent, now: datetime, in_flight: set[int]) -> None:
        rec = JudgmentRecord(q.source, q.event_id, q.rule_id, "unjudged", 0.0, "none", 0,
                             self.modes.mode_for(q.source, q.rule_id), {}, self.judge.backend.model_name,
                             0.0, now)
        self._save(rec, q, in_flight)
        self.counters.add("unjudged")
        self._emit(rec)

    def process_once(self) -> int:
        now = self.now()
        cutoff = now - timedelta(seconds=self.max_age_s)
        stale = self.store.claim_stale(cutoff, STALE_SWEEP)
        batch = self.store.claim_batch(self.batch_size, newest_first=True)
        in_flight = {q.row_id for q in stale + batch}
        try:
            for q in stale:
                self._unjudged(q, now, in_flight)
            self._judge_batch(batch, now, in_flight)
        except BaseException:
            self.store.release(sorted(in_flight))  # 저장 못 한 이벤트는 대기열로 되돌려 다시 처리
            raise
        return len(stale) + len(batch)

    def _judge_batch(self, batch: list[QueuedEvent], now: datetime, in_flight: set[int]) -> None:
        todo: list[tuple[QueuedEvent, Alert, str]] = []
        for q in batch:
            mapping = self.mappings.get(q.source)
            if (now - q.received_at).total_seconds() > self.max_age_s or mapping is None:
                self._unjudged(q, now, in_flight)
                continue
            try:
                alert = normalize(q.raw, mapping)
            except Exception as e:  # noqa: BLE001 - 매핑할 수 없는 이벤트는 판정하지 않고 넘긴다
                log.warning("매핑 실패: source=%s event_id=%s (%s)", q.source, q.event_id, type(e).__name__)
                self._unjudged(q, now, in_flight)
                continue
            # 모드는 한 번만 읽는다: 정책이 쓴 모드와 기록되는 모드가 항상 같도록
            todo.append((q, alert, self.modes.mode_for(q.source, alert.rule_id)))
        if not todo:
            return

        mode_of = {id(alert): mode for _, alert, mode in todo}
        judgments = self.judge.judge([alert for _, alert, _ in todo], mode_for=lambda a: mode_of[id(a)])
        judged_at = self.now()
        for (q, alert, mode), j in zip(todo, judgments):
            d = j.decision
            rec = JudgmentRecord(
                source=q.source, event_id=q.event_id, rule_id=alert.rule_id, verdict=d.verdict,
                confidence=d.confidence, ai_action=d.ai_action, risk_score=d.risk_score, mode=mode,
                probs={k: p.p_yes for k, p in j.probes.items()}, model=j.model,
                latency_ms=j.latency_ms, judged_at=judged_at)
            self._save(rec, q, in_flight)
            self.counters.add_judged(d.verdict, j.latency_ms)
            self._emit(rec)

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
