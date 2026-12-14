"""Analyst feedback (ground-truth labels). A confirmed missed true positive demotes the rule to observe.

Labels are also queued for the indexer outputs, which write them into the alert as ai.feedback.
"""

from __future__ import annotations

import csv
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .evaluate import is_missed_tp
from .mapping import SCOPE_SEP
from .models import LABELS
from .modes import RuleModes
from .outputs import FeedbackTarget, feedback_output
from .store import Store

LABEL_COLUMN = "label"
# A CSV exported from the Wazuh dashboard's Discover names each column after its field.
KEY_COLUMNS = ("ai.feedback_key", "feedback_key")
ALERT_COLUMNS = (*KEY_COLUMNS, "event_id", "id")
# Discover's CSV report (Reporting -> Generate CSV) escapes the dots of a selected field (ai\.feedback_key) and,
# when no field is selected, names every field under _source (_source.ai.feedback_key).
_SOURCE_PREFIX = "_source."


def _column_name(name: str) -> str:
    name = name.replace("\\.", ".")
    return name[len(_SOURCE_PREFIX):] if name.startswith(_SOURCE_PREFIX) else name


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


def parse_feedback_key(key: str, sources: Collection[str] = ()) -> tuple[str, str]:
    """(source, event_id) of "<source>:<event_id>". The longest known source name that fits wins, since a
    name may contain ':'. Without known sources the key is split at the first ':'."""
    fits = [s for s in sources if key.startswith(f"{s}:") and len(key) > len(s) + 1]
    if fits:
        source = max(fits, key=len)
        return source, key[len(source) + 1:]
    source, sep, event_id = key.partition(":")
    if sources or not (sep and source and event_id):
        known = f" (sources: {', '.join(sorted(sources))})" if sources else ""
        raise ValueError(f"feedback key {key!r} is not <source>:<event_id> with a known source{known}")
    return source, event_id


@dataclass(frozen=True)
class FeedbackResult:
    matched: bool  # a judgment exists for the same event
    missed_tp: bool
    demoted: bool
    queued: int = 0  # indexer outputs that will write the label into the alert


@dataclass(frozen=True)
class ImportSummary:
    n: int
    matched: int
    missed_tp: int
    demoted: int
    skipped: int = 0  # rows without a label
    duplicates: int = 0  # rows that repeat an earlier row's alert and label
    queued: int = 0
    unmatched_ids: int = 0  # rows named by Wazuh's id column that match no judgment


def demote_if_missed_tp(modes: RuleModes, source: str, rule_id: str, event_id: str, verdict: str,
                        label: str, now: datetime) -> tuple[bool, bool]:
    """(missed_tp, demoted) for one judgment and its analyst label."""
    if not is_missed_tp(verdict, label):
        return False, False
    demoted = modes.auto_demote(source, rule_id, now, {"event_id": event_id, "verdict": verdict, "label": label})
    return True, demoted


def record_feedback(store: Store, modes: RuleModes, source: str, event_id: str, label: str,
                    analyst: str | None, now: datetime, targets: Sequence[FeedbackTarget] = ()) -> FeedbackResult:
    """Saves the label and queues it for each indexer output in `targets` that writes this source."""
    if label not in LABELS:
        raise ValueError(f"unknown label: {label!r} (expected one of: {', '.join(LABELS)})")
    event_id = resolve_event_id(store, source, event_id)
    j = store.get_judgment(source, event_id)
    record = feedback_output(source, event_id, label, now, j.alert_time if j else None)
    outbox = [(t.sink, record) for t in targets if t.wants(source)]
    store.upsert_feedback(source, event_id, label, analyst, now, outbox=outbox)
    if j is None:
        return FeedbackResult(False, False, False, len(outbox))
    missed, demoted = demote_if_missed_tp(modes, source, j.rule_id, event_id, j.verdict, label, now)
    return FeedbackResult(True, missed, demoted, len(outbox))


def _cell(row: Mapping[str, str | None], column: str, discover: bool = False) -> str:
    value = (row.get(column) or "").strip()
    return "" if discover and value == "-" else value  # Discover shows a missing value as "-"


def _check_columns(path: Path, columns: Sequence[str]) -> None:
    if LABEL_COLUMN not in columns:
        near = [c for c in columns if c.strip().lower() == LABEL_COLUMN or c.strip().lower().endswith(".label")]
        hint = f" (found {', '.join(near)}; the name must be exactly {LABEL_COLUMN})" if near else ""
        raise ValueError(f"{path} line 1: no {LABEL_COLUMN} column{hint}: add a column named {LABEL_COLUMN} "
                         f"with {', '.join(LABELS)} for each alert to import")
    if not set(columns) & set(ALERT_COLUMNS):
        raise ValueError(f"{path} line 1: no column that names the alert: use ai.feedback_key (from Discover), "
                         "event_id (with source or --source), or Wazuh's id and manager.name (from Discover)")


def _alert_of(row: Mapping[str, str | None], default_source: str | None,
              sources: Collection[str]) -> tuple[str, str, str]:
    """(source, event_id, column used) from the first column that has a value: feedback key, event_id, then id."""
    for column in KEY_COLUMNS:
        key = _cell(row, column, discover=True)
        if key:
            return (*parse_feedback_key(key, sources), column)
    source = _cell(row, "source") or default_source
    event_id = _cell(row, "event_id")
    column = "event_id"
    if not event_id:
        column = "id"
        alert_id = _cell(row, "id", discover=True)
        manager = _cell(row, "manager.name", discover=True)
        # The Wazuh mapping keys alerts by id@manager (event_id_scope); a bare id is resolved like one typed in.
        event_id = f"{alert_id}{SCOPE_SEP}{manager}" if alert_id and manager else alert_id
    if not event_id:
        raise ValueError(f"no value in any of {', '.join(ALERT_COLUMNS)}")
    if not source:
        raise ValueError("empty source and no default source given (use --source)")
    return source, event_id, column


# Discover exports full_log, which can be longer than csv's default limit of 128 KiB per field.
_MAX_FIELD = 16 * 1024 * 1024


def import_feedback_csv(path: Path, store: Store, modes: RuleModes, now: datetime,
                        default_source: str | None = None, sources: Collection[str] = (),
                        targets: Sequence[FeedbackTarget] = ()) -> ImportSummary:
    """Validates the whole CSV before saving anything: one bad line means nothing is saved.

    `sources` are the configured source names, to read feedback keys. Rows without a label are skipped, so a
    Discover export can be labeled in part. Two rows for one alert with different labels are an error: letting
    the last win could hide a missed true positive.
    """
    path = Path(path)
    rows: list[tuple[str, str, str, str | None, bool]] = []
    seen: dict[tuple[str, str], tuple[str, int]] = {}
    skipped = duplicates = 0
    if csv.field_size_limit() < _MAX_FIELD:
        csv.field_size_limit(_MAX_FIELD)
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        try:
            columns = [_column_name(c) for c in reader.fieldnames or ()]
            twice = sorted({c for c in columns if c and columns.count(c) > 1})
            if twice:
                raise ValueError(f"{path} line 1: column {', '.join(twice)} appears more than once; keep one")
            reader.fieldnames = columns
            _check_columns(path, columns)
            for rec in reader:
                n = reader.line_num
                label = _cell(rec, LABEL_COLUMN)
                if not label:
                    skipped += 1
                    continue
                if label not in LABELS:
                    raise ValueError(f"{path} line {n}: unknown label {label!r} "
                                     f"(expected one of: {', '.join(LABELS)})")
                try:
                    source, event_id, column = _alert_of(rec, default_source, sources)
                    event_id = resolve_event_id(store, source, event_id)
                except ValueError as e:
                    raise ValueError(f"{path} line {n}: {e}") from e
                first = seen.setdefault((source, event_id), (label, n))
                if first != (label, n):
                    if first[0] != label:
                        raise ValueError(f"{path} line {n}: {source}:{event_id} has label {label!r} here but "
                                         f"{first[0]!r} on line {first[1]}; keep one")
                    duplicates += 1
                    continue
                rows.append((source, event_id, label, _cell(rec, "analyst") or None, column == "id"))
        except UnicodeDecodeError:
            raise ValueError(f"{path} is not UTF-8 text: save it as \"CSV UTF-8\" "
                             "(in Excel: Save As, CSV UTF-8 (Comma delimited))") from None
        except csv.Error as e:
            raise ValueError(f"{path} after line {reader.line_num}: not a readable CSV row: {e}") from None

    matched = missed = demoted = queued = unmatched_ids = 0
    for source, event_id, label, analyst, by_id in rows:
        r = record_feedback(store, modes, source, event_id, label, analyst, now, targets)
        matched += r.matched
        missed += r.missed_tp
        demoted += r.demoted
        queued += r.queued
        unmatched_ids += by_id and not r.matched
    return ImportSummary(n=len(rows), matched=matched, missed_tp=missed, demoted=demoted, skipped=skipped,
                         duplicates=duplicates, queued=queued, unmatched_ids=unmatched_ids)
