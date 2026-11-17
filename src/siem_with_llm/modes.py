"""룰별 모드(observe → prioritize → auto_close), 승격 기준, 감사 로그, 자동 강등.

auto_close로 올리려면 피드백 표본이 기준을 넘어야 한다. 기준 미달이어도 사람이 이유를 적고
force로 올릴 수 있지만, 고정 관찰 룰은 어떤 경우에도 observe에 머문다.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .evaluate import ESCALATED, _as_label, _group, is_missed_tp
from .models import MODES
from .store import Store

_NOT_COMPARED = ESCALATED | {"unjudged"}


@dataclass(frozen=True)
class PromotionConfig:
    min_samples: int = 500
    min_fp_precision: float = 0.99
    max_missed_tp: int = 0


@dataclass(frozen=True)
class RuleStats:
    source: str
    rule_id: str
    mode: str
    n_labeled: int
    agreement_3class: float | None
    agreement_2class: float | None
    fp_precision: float | None
    missed_tp: int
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
        pairs = self.store.labeled_pairs(source, rule_id)
        compared = [(v, lab) for v, lab in pairs if v not in _NOT_COMPARED]
        agree3 = sum(_as_label(v) == lab for v, lab in compared)
        agree2 = sum(_group(_as_label(v)) == _group(lab) for v, lab in compared)
        fp_labels = [lab for v, lab in pairs if v == "fp"]
        fp_precision = (sum(lab == "fp" for lab in fp_labels) / len(fp_labels)) if fp_labels else None
        missed = sum(is_missed_tp(v, lab) for v, lab in pairs)

        p = self.promotion
        reasons: list[str] = []
        if len(pairs) < p.min_samples:
            reasons.append(f"표본 {len(pairs)}/{p.min_samples}건")
        if fp_precision is None:
            reasons.append("오탐 정밀도 없음")
        elif fp_precision < p.min_fp_precision:
            reasons.append(f"오탐 정밀도 {fp_precision:.3f} < {p.min_fp_precision:.3f}")
        if missed > p.max_missed_tp:
            reasons.append(f"정탐 누락 {missed}건 > {p.max_missed_tp}건")

        return RuleStats(
            source=source, rule_id=rule_id, mode=self.mode_for(source, rule_id), n_labeled=len(pairs),
            agreement_3class=(agree3 / len(compared)) if compared else None,
            agreement_2class=(agree2 / len(compared)) if compared else None,
            fp_precision=fp_precision, missed_tp=missed,
            eligible_auto_close=not reasons, reasons=tuple(reasons),
        )

    def set_mode(self, source: str, rule_id: str, mode: str, actor: str, now: datetime,
                 force: bool = False, reason: str | None = None) -> str:
        if mode not in MODES:
            raise ModeError(f"모르는 모드: {mode} (가능: {', '.join(MODES)})")
        if (source, rule_id) in self.pinned and mode != "observe":
            raise ModeError(f"고정 관찰 룰은 observe만 가능: {source}/{rule_id}")
        if force and not (reason and reason.strip()):
            raise ModeError("force에는 reason 필요")
        st = self.stats(source, rule_id)
        if mode == "auto_close" and not st.eligible_auto_close and not force:
            raise ModeError("auto_close 기준 미달: " + ", ".join(st.reasons))
        previous = self.mode_for(source, rule_id)
        self.store.set_mode_row(source, rule_id, mode, now)
        self.store.add_audit(now, actor, "set_mode", source, rule_id, {
            "from": previous, "to": mode, "forced": force, "reason": reason,
            "n_labeled": st.n_labeled, "fp_precision": st.fp_precision, "missed_tp": st.missed_tp,
        })
        return previous

    def auto_demote(self, source: str, rule_id: str, now: datetime, detail: dict) -> bool:
        previous = self.mode_for(source, rule_id)
        if previous == "observe":
            return False
        self.store.set_mode_row(source, rule_id, "observe", now)
        self.store.add_audit(now, "system", "auto_demote", source, rule_id, {**detail, "from": previous})
        return True
