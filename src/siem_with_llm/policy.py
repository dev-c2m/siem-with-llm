"""질문별 확률 → 판정, 신뢰도, 조치(ai_action), 위험도.

LLM을 부르지 않는 순수 함수라서 서비스(계획 2)도 그대로 쓴다.
원칙: 자동 종결은 확신이 높은 오탐(fp)만. 차단된 공격(tp_failed)은 협력사 IP일 수 있으니 절대 자동 종결하지 않는다.
"""

from __future__ import annotations

import random
from collections.abc import Mapping
from dataclasses import dataclass

from .models import MODES, Alert, Decision, Enrichment, ProbeResult

QUESTION_KEYS = ("attack", "success", "benign")


@dataclass(frozen=True)
class PolicyConfig:
    t_attack: float = 0.5
    t_success: float = 0.5
    t_benign: float = 0.7
    min_confidence: float = 0.7  # 이보다 낮으면 uncertain (사람 확인)
    min_coverage: float = 0.5  # Yes·No 확률 합이 이보다 낮으면 판단 불가
    auto_close_min_confidence: float = 0.95
    review_sample_rate: float = 0.02  # 자동 종결 대상 중 사람이 다시 보는 비율
    blocked_actions: tuple[str, ...] = ("blocked", "deny", "drop")


def _verdict(probes: Mapping[str, ProbeResult], alert: Alert, enr: Enrichment,
             cfg: PolicyConfig) -> tuple[str, float, int]:
    """(판정, 신뢰도, 위험도)."""
    action = (alert.device_action or "").strip().lower()
    blocked = action in {x.lower() for x in cfg.blocked_actions}
    results = [probes.get(k) for k in QUESTION_KEYS]

    def base_risk(a: float, s: float) -> int:
        return round(100 * a * (0.5 + 0.5 * s))

    if enr.src_is_partner and blocked:  # 규칙 1
        a = results[0].p_yes if results[0] and results[0].p_yes is not None else 0.0
        s = results[1].p_yes if results[1] and results[1].p_yes is not None else 0.0
        return "blocked_partner_suspect", 1.0, max(base_risk(a, s), 50)

    for r in results:  # 규칙 2
        if r is None or r.p_yes is None or r.error or r.coverage < cfg.min_coverage:
            return "uncertain", 0.0, 50
    a, s, b = (r.p_yes for r in results)  # type: ignore[union-attr]
    risk = base_risk(a, s)

    if enr.src_is_partner and a >= cfg.t_attack:  # 규칙 3
        return "blocked_partner_suspect", a, max(risk, 50)
    if a >= cfg.t_attack and s >= cfg.t_success:  # 규칙 4
        verdict, conf = "tp_success_suspect", min(a, s)
    elif a < cfg.t_attack or b >= cfg.t_benign:  # 규칙 5
        verdict, conf = "fp", max(1 - a, b)
    else:  # 규칙 6
        verdict, conf = "tp_failed", min(a, 1 - s)
    if conf < cfg.min_confidence:  # 규칙 7
        return "uncertain", conf, max(risk, 50)
    return verdict, conf, risk


def decide(probes: Mapping[str, ProbeResult], alert: Alert, enr: Enrichment, cfg: PolicyConfig,
           mode: str, rng: random.Random) -> Decision:
    if mode not in MODES:
        raise ValueError(f"알 수 없는 mode: {mode!r} (가능: {', '.join(MODES)})")
    verdict, conf, risk = _verdict(probes, alert, enr, cfg)

    if verdict == "blocked_partner_suspect":
        action = "prioritize"
    elif mode == "observe":
        action = "none"
    elif mode == "prioritize":
        action = "prioritize"
    elif verdict == "fp" and conf >= cfg.auto_close_min_confidence:
        action = "review_sample" if rng.random() < cfg.review_sample_rate else "auto_close"
    else:
        action = "prioritize"
    return Decision(verdict=verdict, confidence=conf, ai_action=action, risk_score=risk)
