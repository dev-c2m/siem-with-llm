"""Analyst feedback (ground-truth labels). A confirmed missed true positive demotes the rule to observe."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .evaluate import is_missed_tp
from .mapping import SCOPE_SEP
from .models import LABELS
from .modes import RuleModes
from .store import Store


class AmbiguousEventId(ValueError):
    """A bare id that several scoped judgments share, e.g. one alert id from two Wazuh managers."""


def resolve_event_id(store: Store, source: str, event_id: str) -> str:
    """The judged event_id a label is for. An analyst may copy only the alert id (without @manager)."""
    if SCOPE_SEP in event_id or store.get_judgment(source, event_id):
        return event_id
    found = store.scoped_event_ids(source, event_id)
    if len(found) > 1:
        raise AmbiguousEventId(f"event_id {event_id!r} matches several alerts ({', '.join(found[:5])}); "
                               "give the full event_id")
    return found[0] if found else event_id  # not judged yet: kept as given and linked when it is


@dataclass(frozen=True)
class FeedbackResult:
    matched: bool  # a judgment exists for the same event
    missed_tp: bool
    demoted: bool


@dataclass(frozen=True)
class ImportSummary:
    n: int
    matched: int
    missed_tp: int
    demoted: int


def demote_if_missed_tp(modes: RuleModes, source: str, rule_id: str, event_id: str, verdict: str,
                        label: str, now: datetime) -> tuple[bool, bool]:
    """(missed_tp, demoted) for one judgment and its analyst label."""
    if not is_missed_tp(verdict, label):
        return False, False
    demoted = modes.auto_demote(source, rule_id, now, {"event_id": event_id, "verdict": verdict, "label": label})
    return True, demoted


def record_feedback(store: Store, modes: RuleModes, source: str, event_id: str, label: str,
                    analyst: str | None, now: datetime) -> FeedbackResult:
    if label not in LABELS:
        raise ValueError(f"unknown label: {label!r} (expected one of: {', '.join(LABELS)})")
    event_id = resolve_event_id(store, source, event_id)
    store.upsert_feedback(source, event_id, label, analyst, now)
    j = store.get_judgment(source, event_id)
    if j is None:
        return FeedbackResult(False, False, False)
    missed, demoted = demote_if_missed_tp(modes, source, j.rule_id, event_id, j.verdict, label, now)
    return FeedbackResult(True, missed, demoted)


def import_feedback_csv(path: Path, store: Store, modes: RuleModes, now: datetime,
                        default_source: str | None = None) -> ImportSummary:
    """Validates the whole CSV before saving anything: one bad line means nothing is saved."""
    path = Path(path)
    rows: list[tuple[str, str, str, str | None]] = []
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        missing = {"event_id", "label"} - set(reader.fieldnames or ())
        if missing:
            raise ValueError(f"{path} line 1: missing required columns: {', '.join(sorted(missing))}")
        for rec in reader:
            n = reader.line_num
            source = (rec.get("source") or "").strip() or default_source
            event_id = (rec.get("event_id") or "").strip()
            label = (rec.get("label") or "").strip()
            analyst = (rec.get("analyst") or "").strip() or None
            if not source:
                raise ValueError(f"{path} line {n}: empty source and no default source given")
            if not event_id:
                raise ValueError(f"{path} line {n}: empty event_id")
            if label not in LABELS:
                raise ValueError(f"{path} line {n}: unknown label {label!r} (expected one of: {', '.join(LABELS)})")
            try:
                event_id = resolve_event_id(store, source, event_id)
            except AmbiguousEventId as e:
                raise ValueError(f"{path} line {n}: {e}") from e
            rows.append((source, event_id, label, analyst))

    matched = missed = demoted = 0
    for source, event_id, label, analyst in rows:
        r = record_feedback(store, modes, source, event_id, label, analyst, now)
        matched += r.matched
        missed += r.missed_tp
        demoted += r.demoted
    return ImportSummary(n=len(rows), matched=matched, missed_tp=missed, demoted=demoted)
