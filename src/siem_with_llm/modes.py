"""Per-rule modes (observe -> prioritize -> auto_close), promotion criteria and auto-demotion.

Promotion to auto_close needs enough analyst feedback. A human can force it with a reason, but a
pinned rule always stays in observe.

fp precision is compared by its Wilson lower bound, so a handful of lucky fp judgments cannot look
like 100% precision. Statistics only count judgments made by the rule's current judge (model, question
pack and settings); feedback on an older judge says little about the new one.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime

from .evaluate import ESCALATED, as_label, label_group, is_missed_tp
from .models import MODES
from .store import Store

_NOT_COMPARED = ESCALATED | {"unjudged"}
AUDIT_ACTIONS = ("set_mode", "auto_demote")
_Z95 = 1.96


def wilson_lower(successes: int, n: int, z: float = _Z95) -> float:
    """Lower end of the Wilson score interval for a proportion."""
    if n <= 0:
        return 0.0
    p = successes / n
    z2 = z * z
    centre = p + z2 / (2 * n)
    margin = z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n))
    return max(0.0, (centre - margin) / (1 + z2 / n))


@dataclass(frozen=True)
class PromotionConfig:
    min_samples: int = 500
    min_fp_precision: float = 0.99
    max_missed_tp: int = 0
    min_fp_judgments: int = 30  # fp verdicts with feedback; precision from fewer is noise

    def __post_init__(self) -> None:
        def whole(v) -> bool:
            return isinstance(v, int) and not isinstance(v, bool)

        if not whole(self.min_samples) or self.min_samples < 1:
            raise ValueError(f"min_samples must be a whole number of at least 1, got {self.min_samples!r}")
        if not whole(self.max_missed_tp) or self.max_missed_tp < 0:
            raise ValueError(f"max_missed_tp must be a whole number of at least 0, got {self.max_missed_tp!r}")
        if not whole(self.min_fp_judgments) or self.min_fp_judgments < 1:
            raise ValueError(f"min_fp_judgments must be a whole number of at least 1, got {self.min_fp_judgments!r}")
        p = self.min_fp_precision
        if isinstance(p, bool) or not isinstance(p, (int, float)) or not 0.0 <= p <= 1.0:
            raise ValueError(f"min_fp_precision must be between 0 and 1, got {p!r}")


@dataclass(frozen=True)
class RuleStats:
    source: str
    rule_id: str
    mode: str
    n_labeled: int
    agreement_3class: float | None
    agreement_2class: float | None
    fp_precision: float | None
    fp_precision_low: float | None  # Wilson 95% lower bound; this is what promotion compares
    fp_judged: int  # fp verdicts that have feedback
    missed_tp: int
    judge_version: str | None  # the statistics count only this judge's judgments
    eligible_auto_close: bool
    reasons: tuple[str, ...]


class ModeError(ValueError):
    pass


class RuleModes:
    def __init__(self, store: Store, promotion: PromotionConfig,
                 pinned: frozenset[tuple[str, str]] = frozenset()):
        self.store = store
        self.promotion = promotion
        self.pinned = pinned

    def mode_for(self, source: str, rule_id: str) -> str:
        if (source, rule_id) in self.pinned:
            return "observe"
        return self.store.get_mode(source, rule_id) or "observe"

    def stats(self, source: str, rule_id: str) -> RuleStats:
        judge_version = self.store.latest_judge_version(source, rule_id)
        pairs = self.store.labeled_pairs(source, rule_id, judge_version=judge_version)
        compared = [(v, lab) for v, lab in pairs if v not in _NOT_COMPARED]
        agree3 = sum(as_label(v) == lab for v, lab in compared)
        agree2 = sum(label_group(as_label(v)) == label_group(lab) for v, lab in compared)
        fp_labels = [lab for v, lab in pairs if v == "fp"]
        fp_right = sum(lab == "fp" for lab in fp_labels)
        fp_precision = (fp_right / len(fp_labels)) if fp_labels else None
        fp_low = wilson_lower(fp_right, len(fp_labels)) if fp_labels else None
        missed = sum(is_missed_tp(v, lab) for v, lab in pairs)

        p = self.promotion
        reasons: list[str] = []
        if len(pairs) < p.min_samples:
            reasons.append(f"samples {len(pairs)}/{p.min_samples}")
        if len(fp_labels) < p.min_fp_judgments:
            reasons.append(f"fp judgments {len(fp_labels)}/{p.min_fp_judgments}")
        elif fp_low is not None and fp_low < p.min_fp_precision:
            reasons.append(f"fp precision {fp_precision:.3f} (lower bound {fp_low:.3f} < {p.min_fp_precision:.3f})")
        if missed > p.max_missed_tp:
            reasons.append(f"missed true positives {missed} > {p.max_missed_tp}")

        return RuleStats(
            source=source, rule_id=rule_id, mode=self.mode_for(source, rule_id), n_labeled=len(pairs),
            agreement_3class=(agree3 / len(compared)) if compared else None,
            agreement_2class=(agree2 / len(compared)) if compared else None,
            fp_precision=fp_precision, fp_precision_low=fp_low, fp_judged=len(fp_labels), missed_tp=missed,
            judge_version=judge_version,
            eligible_auto_close=not reasons, reasons=tuple(reasons),
        )

    def set_mode(self, source: str, rule_id: str, mode: str, actor: str, now: datetime,
                 force: bool = False, reason: str | None = None) -> str:
        if mode not in MODES:
            raise ModeError(f"unknown mode: {mode} (expected one of: {', '.join(MODES)})")
        if (source, rule_id) in self.pinned and mode != "observe":
            raise ModeError(f"pinned rule can only be in observe: {source}/{rule_id}")
        if force and not (reason and reason.strip()):
            raise ModeError("force requires a reason")
        st = self.stats(source, rule_id)
        if mode == "auto_close" and not st.eligible_auto_close and not force:
            raise ModeError("auto_close criteria not met: " + ", ".join(st.reasons))
        previous = self.mode_for(source, rule_id)
        self.store.set_mode_row(source, rule_id, mode, now)
        self.store.add_audit(now, actor, "set_mode", source, rule_id, {
            "from": previous, "to": mode, "forced": force, "reason": reason,
            "n_labeled": st.n_labeled, "fp_precision": st.fp_precision, "fp_precision_low": st.fp_precision_low,
            "missed_tp": st.missed_tp, "judge_version": st.judge_version,
        })
        return previous

    def demote_auto_close(self, now: datetime, detail: dict) -> list[tuple[str, str]]:
        """Every auto_close rule goes back to observe, e.g. when the judge changed."""
        rules = self.store.rules_in_mode("auto_close")
        for source, rule_id in rules:
            self.auto_demote(source, rule_id, now, detail)
        return rules

    def auto_demote(self, source: str, rule_id: str, now: datetime, detail: dict) -> bool:
        previous = self.mode_for(source, rule_id)
        if previous == "observe":
            return False
        self.store.set_mode_row(source, rule_id, "observe", now)
        self.store.add_audit(now, "system", "auto_demote", source, rule_id, {**detail, "from": previous})
        return True
