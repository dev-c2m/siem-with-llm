"""분석가 피드백(정답 라벨) 기록. 정탐 누락이 확인되면 그 룰을 바로 observe로 내린다."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .evaluate import is_missed_tp
from .models import LABELS
from .modes import RuleModes
from .store import Store


@dataclass(frozen=True)
class FeedbackResult:
    matched: bool  # 같은 이벤트의 판정이 있었는가
    missed_tp: bool
    demoted: bool


@dataclass(frozen=True)
class ImportSummary:
    n: int
    matched: int
    missed_tp: int
    demoted: int


def record_feedback(store: Store, modes: RuleModes, source: str, event_id: str, label: str,
                    analyst: str | None, now: datetime) -> FeedbackResult:
    if label not in LABELS:
        raise ValueError(f"모르는 label: {label!r} (가능: {', '.join(LABELS)})")
    store.upsert_feedback(source, event_id, label, analyst, now)
    j = store.get_judgment(source, event_id)
    if j is None:
        return FeedbackResult(False, False, False)
    if not is_missed_tp(j.verdict, label):
        return FeedbackResult(True, False, False)
    demoted = modes.auto_demote(source, j.rule_id, now,
                                {"event_id": event_id, "verdict": j.verdict, "label": label})
    return FeedbackResult(True, True, demoted)


def import_feedback_csv(path: Path, store: Store, modes: RuleModes, now: datetime,
                        default_source: str | None = None) -> ImportSummary:
    """CSV를 모두 검사한 뒤에만 저장한다. 한 줄이라도 틀리면 아무것도 저장하지 않는다."""
    path = Path(path)
    rows: list[tuple[str, str, str, str | None]] = []
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        missing = {"event_id", "label"} - set(reader.fieldnames or ())
        if missing:
            raise ValueError(f"{path} line 1: 필수 열 없음: {', '.join(sorted(missing))}")
        for rec in reader:
            n = reader.line_num
            source = (rec.get("source") or "").strip() or default_source
            event_id = (rec.get("event_id") or "").strip()
            label = (rec.get("label") or "").strip()
            analyst = (rec.get("analyst") or "").strip() or None
            if not source:
                raise ValueError(f"{path} line {n}: source가 비었고 기본 source도 없음")
            if not event_id:
                raise ValueError(f"{path} line {n}: event_id가 비었음")
            if label not in LABELS:
                raise ValueError(f"{path} line {n}: 모르는 label {label!r} (가능: {', '.join(LABELS)})")
            rows.append((source, event_id, label, analyst))

    matched = missed = demoted = 0
    for source, event_id, label, analyst in rows:
        r = record_feedback(store, modes, source, event_id, label, analyst, now)
        matched += r.matched
        missed += r.missed_tp
        demoted += r.demoted
    return ImportSummary(n=len(rows), matched=matched, missed_tp=missed, demoted=demoted)
