"""Question probabilities -> verdict, confidence, ai_action, risk score and the reason for the verdict.

Rule: only a high-confidence false positive (fp) is ever auto-closed. A blocked attack (tp_failed)
may be a block on an IP that should never be blocked, so it is never auto-closed.

An fp needs more than a low attack answer, because text the attacker controls can talk that answer down.
The real guard is a near-zero attack answer (fp_min_confidence). The response status only narrows where an
fp can appear: it is set by the server, so text in the request cannot change it, but an attacker can still
draw a 4xx on purpose, so a 4xx is not proof that the request was not processed.
"""

from __future__ import annotations

import math
import random
from collections.abc import Mapping
from dataclasses import dataclass, fields
from typing import NamedTuple

from .models import MODES, NO_YES_NO_ERROR, Alert, Decision, Enrichment, ProbeResult
from .questions import REQUIRED_KEYS

# Part of the judge version. Bump it whenever _verdict's logic changes (not just its reason text):
# judgments of a new version start new promotion statistics, so auto_close rules go back to observe.
POLICY_VERSION = 2


@dataclass(frozen=True)
class PolicyConfig:
    t_attack: float = 0.5
    t_success: float = 0.5
    t_benign: float = 0.7
    t_failed: float = 0.5  # only used when the pack has the optional 'failed' question
    min_confidence: float = 0.7  # below this the verdict becomes uncertain (human review)
    min_coverage: float = 0.5  # below this P(Yes)+P(No) the answer is unusable
    fp_min_confidence: float = 0.95  # an fp needs 1 - P(attack) at least this; lower lets injected text win
    auto_close_min_confidence: float = 0.95
    review_sample_rate: float = 0.02  # share of auto-close candidates sent back to a human
    # "403": Wazuh has no device action field, so a WAF block shows up only as that status.
    blocked_actions: tuple[str, ...] = ("blocked", "deny", "drop", "403")

    def __post_init__(self) -> None:
        for f in fields(self):
            v = getattr(self, f.name)
            if f.name == "blocked_actions":
                # A bare string would be read as its characters: "403" would match "4", "0" and "3".
                if not isinstance(v, (tuple, list)) or not all(isinstance(x, str) for x in v):
                    raise ValueError(f"blocked_actions must be a list of strings, e.g. [blocked, deny, \"403\"], "
                                     f"got {v!r}")
                continue
            # bool is an int in Python: true would pass as 1.
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0.0 <= v <= 1.0:
                raise ValueError(f"{f.name} must be a number between 0 and 1, got {v!r}")
        if self.fp_min_confidence < self.min_confidence:
            raise ValueError(f"fp_min_confidence ({self.fp_min_confidence}) must be at least "
                             f"min_confidence ({self.min_confidence})")


class _Outcome(NamedTuple):
    verdict: str
    confidence: float
    risk: int
    policy_rule: str
    reason: str


def blocked_action(alert: Alert, cfg: PolicyConfig) -> str | None:
    """The configured blocked_actions value (lower case) that the alert's device action matches, or None."""
    action = (alert.device_action or "").strip().lower()
    return next((x.lower() for x in cfg.blocked_actions if x.lower() == action), None)


def is_blocked(alert: Alert, cfg: PolicyConfig) -> bool:
    return blocked_action(alert, cfg) is not None


def skipped_questions(alert: Alert, cfg: PolicyConfig) -> set[str]:
    """Questions whose answer the policy would ignore for this alert, so the engine need not ask them."""
    return {"failed"} if is_blocked(alert, cfg) else set()


def _number_pair(value: float, threshold: float) -> tuple[str, str]:
    """Both numbers with the same digits: at least enough (2 to 6) to show the threshold as configured,
    then more (up to 4) while the value would print equal to an unequal threshold; repr as a last resort."""
    start = next((d for d in range(2, 7) if float(f"{threshold:.{d}f}") == threshold), 6)
    for digits in range(start, max(start, 4) + 1):
        v, t = f"{value:.{digits}f}", f"{threshold:.{digits}f}"
        if v != t or value == threshold:
            return v, t
    return repr(value), repr(threshold)


def _compare(name: str, value: float, threshold: float, threshold_name: str = "") -> str:
    v, t = _number_pair(value, threshold)
    op = ">=" if value >= threshold else "<"
    return f"{name} {v} {op} {threshold_name + ' ' if threshold_name else ''}{t}"


def _p_yes(r: ProbeResult | None) -> float | None:
    # Only the HTTP backend checks its numbers; NaN from another backend would crash round() or
    # silently fail every threshold comparison.
    return r.p_yes if r is not None and r.p_yes is not None and math.isfinite(r.p_yes) else None


def _unusable(r: ProbeResult | None, cfg: PolicyConfig) -> str | None:
    """Why an answer cannot be used, or None if it can. Never the error text itself: the reason reaches
    everyone who reads the indexer, and a server error may carry a URL or a key."""
    if r is None:
        return "no answer"
    if r.error and r.error != NO_YES_NO_ERROR:
        return "LLM error"
    if r.error or r.p_yes is None:
        return "no yes/no answer"
    if not math.isfinite(r.p_yes):
        return "P(Yes) is not a number"
    if not math.isfinite(r.coverage):
        return "coverage is not a number"
    if r.coverage < cfg.min_coverage:
        return _compare("coverage", r.coverage, cfg.min_coverage, "min_coverage")
    return None


def _fp_shortfalls(a: float, alert: Alert, blocked: str | None, device: str, cfg: PolicyConfig) -> list[str]:
    """What keeps a likely non-attack from being an fp; empty if nothing does."""
    missing = []
    if 1 - a < cfg.fp_min_confidence:
        missing.append(_compare("1 - attack", 1 - a, cfg.fp_min_confidence, "fp_min_confidence"))
    status = alert.status
    if status is None:
        missing.append("no response status")
    elif status == 499:  # nginx: the client hung up, so the server may still have run the request
        missing.append("status 499 is a client disconnect")
    elif not 400 <= status <= 499:  # 2xx/3xx: the request was served; 5xx: may be the attack working
        missing.append(f"status {status} is not 4xx")
    if blocked is not None:  # the device saw an attack; a human should see a block on a harmless request
        missing.append(device)
    return missing


def _verdict(probes: Mapping[str, ProbeResult], alert: Alert, enr: Enrichment, cfg: PolicyConfig) -> _Outcome:
    blocked = blocked_action(alert, cfg)
    results = [probes.get(k) for k in REQUIRED_KEYS]  # attack, success, benign

    def base_risk(a: float, s: float) -> int:
        return round(100 * a * (0.5 + 0.5 * s))

    device = f"device blocked it ({blocked or 'empty device action'})"
    if enr.src_is_block_exempt and blocked is not None:  # rule 1
        a, s = (_p_yes(r) or 0.0 for r in results[:2])
        return _Outcome("block_exempt_check", 1.0, max(base_risk(a, s), 50), "exempt_blocked",
                        f"source IP is block-exempt and the {device} -> block_exempt_check")

    for key, r in zip(REQUIRED_KEYS, results):  # rule 2
        unusable = _unusable(r, cfg)
        if unusable:
            return _Outcome("uncertain", 0.0, 50, "unusable_answer", f"{key} answer unusable: {unusable} -> uncertain")
    a, s, b = (r.p_yes for r in results)  # type: ignore[union-attr]
    risk = base_risk(a, s)
    attack, success = _compare("attack", a, cfg.t_attack), _compare("success", s, cfg.t_success)
    benign = _compare("benign", b, cfg.t_benign)

    if enr.src_is_block_exempt and a >= cfg.t_attack:  # rule 3
        return _Outcome("block_exempt_check", a, max(risk, 50), "exempt_attack",
                        f"source IP is block-exempt, {attack} -> block_exempt_check")
    if a >= cfg.t_attack and s >= cfg.t_success:  # rule 4
        verdict, conf, rule, why = "tp_success_suspect", min(a, s), "attack_success", f"{attack}, {success}"
    elif a < cfg.t_attack:  # rule 5
        missing = _fp_shortfalls(a, alert, blocked, device, cfg)
        if missing:
            return _Outcome("uncertain", 1 - a, max(risk, 50), "fp_unconfirmed",
                            f"{attack} but {', '.join(missing)} -> uncertain")
        why = (f"{attack}, {_compare('1 - attack', 1 - a, cfg.fp_min_confidence, 'fp_min_confidence')}, "
               f"status {alert.status} is 4xx and not blocked")
        verdict, conf, rule = "fp", 1 - a, "not_attack"
    elif b >= cfg.t_benign:  # likely attack and likely benign: contradictory, send to a human
        return _Outcome("uncertain", 0.0, max(risk, 50), "attack_and_benign",
                        f"{attack}, {success}, {benign}: both an attack and benign -> uncertain")
    else:  # rule 6
        failed = probes.get("failed")  # optional: does the alert show that the attack did not work?
        facts = f"{attack}, {success}, {benign}"
        if blocked is not None:  # the device's block is the evidence
            verdict, conf, rule, why = "tp_failed", min(a, 1 - s), "attack_blocked", f"{facts}, {device}"
        elif failed is None:  # the pack has no such question
            verdict, conf, rule, why = "tp_failed", min(a, 1 - s), "attack_not_success", facts
        else:
            unusable = _unusable(failed, cfg)
            if unusable:
                return _Outcome("uncertain", 0.0, max(risk, 50), "unusable_failed_answer",
                                f"{facts}, failed answer unusable: {unusable} -> uncertain")
            f = failed.p_yes
            why = f"{facts}, {_compare('failed', f, cfg.t_failed)}"
            if f < cfg.t_failed:  # an attack, but nothing shows whether it worked: a human decides
                return _Outcome("uncertain", min(a, 1 - f), max(risk, 50), "outcome_unknown", f"{why} -> uncertain")
            verdict, conf, rule = "tp_failed", min(a, 1 - s, f), "attack_failed"
    why = f"{why} -> {verdict}"
    if conf < cfg.min_confidence:  # rule 7
        return _Outcome("uncertain", conf, max(risk, 50), "low_confidence",
                        f"{why}; {_compare('confidence', conf, cfg.min_confidence, 'min_confidence')} -> uncertain")
    return _Outcome(verdict, conf, risk, rule, why)


def decide(probes: Mapping[str, ProbeResult], alert: Alert, enr: Enrichment, cfg: PolicyConfig,
           mode: str, rng: random.Random) -> Decision:
    if mode not in MODES:
        raise ValueError(f"unknown mode: {mode!r} (expected one of: {', '.join(MODES)})")
    outcome = _verdict(probes, alert, enr, cfg)
    verdict, conf = outcome.verdict, outcome.confidence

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
    return Decision(verdict=verdict, confidence=conf, ai_action=action, risk_score=outcome.risk,
                    policy_rule=outcome.policy_rule, reason=outcome.reason)
