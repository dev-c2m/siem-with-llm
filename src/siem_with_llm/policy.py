"""Question probabilities -> verdict, confidence, ai_action and risk score.

Rule: only a high-confidence false positive (fp) is ever auto-closed. A blocked attack (tp_failed)
may be a block on an IP that should never be blocked, so it is never auto-closed.
"""

from __future__ import annotations

import math
import random
from collections.abc import Mapping
from dataclasses import dataclass, fields

from .models import MODES, Alert, Decision, Enrichment, ProbeResult
from .questions import REQUIRED_KEYS



@dataclass(frozen=True)
class PolicyConfig:
    t_attack: float = 0.5
    t_success: float = 0.5
    t_benign: float = 0.7
    t_failed: float = 0.5  # only used when the pack has the optional 'failed' question
    min_confidence: float = 0.7  # below this the verdict becomes uncertain (human review)
    min_coverage: float = 0.5  # below this P(Yes)+P(No) the answer is unusable
    auto_close_min_confidence: float = 0.95
    review_sample_rate: float = 0.02  # share of auto-close candidates sent back to a human
    # "403": Wazuh has no device action field, so a WAF block shows up only as that status.
    blocked_actions: tuple[str, ...] = ("blocked", "deny", "drop", "403")

    def __post_init__(self) -> None:
        for f in fields(self):
            v = getattr(self, f.name)
            if isinstance(v, (int, float)) and not 0.0 <= v <= 1.0:
                raise ValueError(f"{f.name} must be between 0 and 1, got {v}")


def is_blocked(alert: Alert, cfg: PolicyConfig) -> bool:
    action = (alert.device_action or "").strip().lower()
    return action in {x.lower() for x in cfg.blocked_actions}


def skipped_questions(alert: Alert, cfg: PolicyConfig) -> set[str]:
    """Questions whose answer the policy would ignore for this alert, so the engine need not ask them."""
    return {"failed"} if is_blocked(alert, cfg) else set()


def _p_yes(r: ProbeResult | None) -> float | None:
    # Only the HTTP backend checks its numbers; NaN from another backend would crash round() or
    # silently fail every threshold comparison.
    return r.p_yes if r is not None and r.p_yes is not None and math.isfinite(r.p_yes) else None


def _unusable(r: ProbeResult | None, cfg: PolicyConfig) -> bool:
    if r is None or _p_yes(r) is None or r.error:
        return True
    return not (math.isfinite(r.coverage) and r.coverage >= cfg.min_coverage)


def _verdict(probes: Mapping[str, ProbeResult], alert: Alert, enr: Enrichment,
             cfg: PolicyConfig) -> tuple[str, float, int]:
    """(verdict, confidence, risk)."""
    blocked = is_blocked(alert, cfg)
    results = [probes.get(k) for k in REQUIRED_KEYS]  # attack, success, benign

    def base_risk(a: float, s: float) -> int:
        return round(100 * a * (0.5 + 0.5 * s))

    if enr.src_is_block_exempt and blocked:  # rule 1
        a, s = (_p_yes(r) or 0.0 for r in results[:2])
        return "block_exempt_check", 1.0, max(base_risk(a, s), 50)

    for r in results:  # rule 2
        if _unusable(r, cfg):
            return "uncertain", 0.0, 50
    a, s, b = (r.p_yes for r in results)  # type: ignore[union-attr]
    risk = base_risk(a, s)

    if enr.src_is_block_exempt and a >= cfg.t_attack:  # rule 3
        return "block_exempt_check", a, max(risk, 50)
    if a >= cfg.t_attack and s >= cfg.t_success:  # rule 4
        verdict, conf = "tp_success_suspect", min(a, s)
    elif a < cfg.t_attack:  # rule 5
        verdict, conf = "fp", max(1 - a, b)
    elif b >= cfg.t_benign:  # likely attack and likely benign: contradictory, send to a human
        return "uncertain", 0.0, max(risk, 50)
    else:  # rule 6
        failed = probes.get("failed")  # optional: does the alert show that the attack did not work?
        if blocked or failed is None:  # the device's block is the evidence; or the pack has no such question
            verdict, conf = "tp_failed", min(a, 1 - s)
        elif _unusable(failed, cfg):
            return "uncertain", 0.0, max(risk, 50)
        else:
            f = failed.p_yes
            if f < cfg.t_failed:  # an attack, but nothing shows whether it worked: a human decides
                return "uncertain", min(a, 1 - f), max(risk, 50)
            verdict, conf = "tp_failed", min(a, 1 - s, f)
    if conf < cfg.min_confidence:  # rule 7
        return "uncertain", conf, max(risk, 50)
    return verdict, conf, risk


def decide(probes: Mapping[str, ProbeResult], alert: Alert, enr: Enrichment, cfg: PolicyConfig,
           mode: str, rng: random.Random) -> Decision:
    if mode not in MODES:
        raise ValueError(f"unknown mode: {mode!r} (expected one of: {', '.join(MODES)})")
    verdict, conf, risk = _verdict(probes, alert, enr, cfg)

    if verdict == "block_exempt_check":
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
