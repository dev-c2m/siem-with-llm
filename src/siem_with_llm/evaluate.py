"""Accuracy, missed true positives and latency against labeled data."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field

from .models import Judgment

ESCALATED = frozenset({"uncertain", "block_exempt_check"})  # verdicts handed to a human


@dataclass
class EvalReport:
    n: int
    n_escalated: int
    escalation_rate: float
    accuracy_3class: float | None
    accuracy_2class: float | None
    fp_precision: float | None
    missed_tp: int
    missed_tp_ids: list[str] = field(default_factory=list)
    latency_p50_ms: float = 0.0
    latency_p95_ms: float = 0.0
    confusion: dict[str, dict[str, int]] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _percentile(values: Sequence[float], q: float) -> float:
    """Nearest-rank percentile."""
    if not values:
        return 0.0
    s = sorted(values)
    rank = max(1, math.ceil(q / 100 * len(s)))
    return s[rank - 1]


def as_label(verdict: str) -> str:
    return "tp_success" if verdict == "tp_success_suspect" else verdict


def label_group(label: str) -> str:
    return "tp" if label.startswith("tp_") else label


def is_missed_tp(verdict: str, label: str) -> bool:
    """An attack judged fp, or a successful attack judged tp_failed."""
    return (verdict == "fp" and label.startswith("tp_")) or (label == "tp_success" and verdict == "tp_failed")


def evaluate(judgments: Sequence[Judgment], labels: Mapping[str, str]) -> EvalReport:
    confusion: dict[str, dict[str, int]] = {}
    judged = correct3 = correct2 = n_escalated = 0
    fp_total = fp_correct = 0
    missed: list[str] = []
    for j in judgments:
        eid = j.alert.event_id
        label = labels[eid]
        verdict = j.decision.verdict
        row = confusion.setdefault(label, {})
        row[verdict] = row.get(verdict, 0) + 1
        if verdict in ESCALATED:
            n_escalated += 1
            continue
        judged += 1
        correct3 += as_label(verdict) == label
        correct2 += label_group(as_label(verdict)) == label_group(label)
        if verdict == "fp":
            fp_total += 1
            fp_correct += label == "fp"
        if is_missed_tp(verdict, label):
            missed.append(eid)
    n = len(judgments)
    lat = [j.latency_ms for j in judgments]
    return EvalReport(
        n=n, n_escalated=n_escalated, escalation_rate=(n_escalated / n) if n else 0.0,
        accuracy_3class=(correct3 / judged) if judged else None,
        accuracy_2class=(correct2 / judged) if judged else None,
        fp_precision=(fp_correct / fp_total) if fp_total else None,
        missed_tp=len(missed), missed_tp_ids=missed,
        latency_p50_ms=_percentile(lat, 50), latency_p95_ms=_percentile(lat, 95),
        confusion=confusion,
    )
