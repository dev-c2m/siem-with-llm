import random

import pytest

from siem_with_llm.models import NO_YES_NO_ERROR, Alert, Enrichment, ProbeResult
from siem_with_llm.policy import PolicyConfig, decide

CFG = PolicyConfig()


def P(a, s, b):
    return {k: ProbeResult(p_yes=v, coverage=1.0, latency_ms=1.0) for k, v in
            (("attack", a), ("success", s), ("benign", b))}


def A(device_action=None, status=None):
    return Alert(event_id="e", source_siem="g", rule_id="1", src_ip="198.51.100.3",
                 device_action=device_action, status=status)


# An fp also needs a response that shows the server turned the request away (4xx, not blocked).
NF = A(status=404)


E = Enrichment(resp_ratio=None, src_alert_count=1, src_is_block_exempt=False)
EP = Enrichment(resp_ratio=None, src_alert_count=1, src_is_block_exempt=True)


def R():
    return random.Random(0)


@pytest.mark.parametrize("probs,verdict,conf", [
    (P(0.99, 0.90, 0.00), "tp_success_suspect", 0.90),
    (P(0.99, 0.00, 0.00), "tp_failed", 0.99),
    (P(0.00, 0.01, 0.93), "fp", 1.00),
    (P(0.46, 0.30, 0.50), "uncertain", 0.54),
    (P(0.60, 0.45, 0.10), "uncertain", 0.55),
])
def test_verdicts(probs, verdict, conf):
    d = decide(probs, NF, E, CFG, "observe", R())
    assert d.verdict == verdict and d.confidence == pytest.approx(conf) and d.ai_action == "none"


def test_invalid_probe_is_uncertain():
    probs = P(0.99, 0.0, 0.0)
    probs["success"] = ProbeResult(p_yes=None, coverage=0.0, latency_ms=0.0, error="timeout")
    d = decide(probs, A(), E, CFG, "auto_close", R())
    assert (d.verdict, d.confidence, d.ai_action, d.risk_score) == ("uncertain", 0.0, "prioritize", 50)
    low = P(0.99, 0.0, 0.0)
    low["attack"] = ProbeResult(p_yes=0.99, coverage=0.3, latency_ms=0.0)
    assert decide(low, A(), E, CFG, "observe", R()).verdict == "uncertain"
    missing = P(0.0, 0.0, 0.99)
    del missing["benign"]
    assert decide(missing, A(), E, CFG, "auto_close", R()).verdict == "uncertain"


def test_block_exempt_rules_override_mode():
    d = decide(P(0.10, 0.0, 0.9), A("Blocked"), EP, CFG, "observe", R())
    assert (d.verdict, d.confidence, d.ai_action) == ("block_exempt_check", 1.0, "prioritize")
    d = decide(P(0.80, 0.0, 0.0), A(), EP, CFG, "observe", R())
    assert d.verdict == "block_exempt_check" and d.confidence == pytest.approx(0.8)


def test_auto_close_only_confident_fp():
    assert decide(P(0.0, 0.0, 0.97), NF, E, CFG, "auto_close", R()).ai_action == "auto_close"
    assert decide(P(0.10, 0.0, 0.80), NF, E, CFG, "auto_close", R()).ai_action == "prioritize"
    # A blocked attack (tp_failed) is never auto-closed, however confident.
    assert decide(P(0.99, 0.0, 0.0), A("blocked"), E, CFG, "auto_close", R()).ai_action == "prioritize"


def test_benign_never_overrides_a_likely_attack():
    d = decide(P(0.99, 0.0, 0.99), A(), E, CFG, "auto_close", R())
    assert (d.verdict, d.ai_action) == ("uncertain", "prioritize") and d.risk_score >= 50


def test_review_sample_rate():
    rng = random.Random(1)
    actions = [decide(P(0.0, 0.0, 0.99), NF, E, CFG, "auto_close", rng).ai_action for _ in range(5000)]
    rate = actions.count("review_sample") / len(actions)
    assert 0.01 < rate < 0.03 and set(actions) == {"auto_close", "review_sample"}


def test_risk_score_and_unknown_mode():
    assert decide(P(0.99, 0.90, 0.0), A(), E, CFG, "prioritize", R()).risk_score == 94
    assert decide(P(0.0, 0.0, 0.99), NF, E, CFG, "prioritize", R()).risk_score == 0
    assert decide(P(0.46, 0.30, 0.50), A(), E, CFG, "prioritize", R()).risk_score == 50
    with pytest.raises(ValueError):
        decide(P(0.5, 0.5, 0.5), A(), E, CFG, "bogus", R())


def PF(a, s, b, f):
    probes = P(a, s, b)
    probes["failed"] = ProbeResult(p_yes=f, coverage=1.0, latency_ms=1.0)
    return probes


@pytest.mark.parametrize("probs,alert,verdict", [
    (PF(0.99, 0.02, 0.0, 0.95), A(), "tp_failed"),       # the log shows it was blocked or did not work
    (PF(0.99, 0.02, 0.0, 0.10), A(), "uncertain"),       # no evidence either way: outcome unknown
    (PF(0.99, 0.02, 0.0, 0.10), A("deny"), "tp_failed"), # the device says it blocked the request
    (PF(0.99, 0.95, 0.0, 0.10), A(), "tp_success_suspect"),
    (PF(0.02, 0.0, 0.9, 0.0), NF, "fp"),
])
def test_failed_question_decides_the_outcome(probs, alert, verdict):
    assert decide(probs, alert, E, CFG, "observe", R()).verdict == verdict


def test_unknown_outcome_confidence_and_risk():
    d = decide(PF(0.99, 0.02, 0.0, 0.10), A(), E, CFG, "observe", R())
    assert d.verdict == "uncertain" and d.risk_score >= 50


def test_unusable_failed_answer_is_uncertain():
    probes = PF(0.99, 0.02, 0.0, 0.95)
    probes["failed"] = ProbeResult(p_yes=None, coverage=0.0, latency_ms=1.0, error="timeout")
    assert decide(probes, A(), E, CFG, "observe", R()).verdict == "uncertain"


def _timed_out():
    return ProbeResult(p_yes=None, coverage=0.0, latency_ms=1.0, error="timeout")


@pytest.mark.parametrize("failed", [0.95, 0.10, None, "timeout"])
def test_blocked_outcome_does_not_depend_on_the_failed_answer(failed):
    # The engine skips "failed" for blocked alerts, so asked, skipped and broken answers must agree.
    probes = P(0.99, 0.02, 0.0)
    if failed == "timeout":
        probes["failed"] = _timed_out()
    elif failed is not None:
        probes["failed"] = ProbeResult(p_yes=failed, coverage=1.0, latency_ms=1.0)
    d = decide(probes, A("deny"), E, CFG, "observe", R())
    assert (d.verdict, d.confidence, d.risk_score) == ("tp_failed", pytest.approx(0.98), round(100 * 0.99 * 0.51))


def test_skipped_questions_for_blocked_alerts():
    from siem_with_llm.policy import skipped_questions
    assert skipped_questions(A("DENY"), CFG) == {"failed"}
    assert skipped_questions(A("allowed"), CFG) == set() and skipped_questions(A(), CFG) == set()


@pytest.mark.parametrize("field", ["t_attack", "t_failed", "min_confidence", "fp_min_confidence",
                                   "review_sample_rate"])
def test_thresholds_must_be_probabilities(field):
    with pytest.raises(ValueError, match=field):
        PolicyConfig(**{field: 1.5})


@pytest.mark.parametrize("value", ["0.9", True, None, float("nan")])
def test_thresholds_must_be_numbers(value):
    with pytest.raises(ValueError, match="t_attack must be a number between 0 and 1"):
        PolicyConfig(t_attack=value)
    PolicyConfig(t_attack=1, t_success=0)  # whole numbers are fine


NAN, INF = float("nan"), float("inf")


@pytest.mark.parametrize("key,p_yes,coverage", [
    ("attack", NAN, 1.0), ("success", NAN, 1.0), ("benign", NAN, 1.0), ("failed", NAN, 1.0),
    ("attack", INF, 1.0), ("attack", 0.99, NAN), ("failed", 0.95, NAN),
])
def test_non_finite_answers_are_unusable(key, p_yes, coverage):
    # Only the real backend checks its numbers; another backend must not crash the policy or skew it.
    probes = PF(0.99, 0.02, 0.0, 0.95)
    probes[key] = ProbeResult(p_yes=p_yes, coverage=coverage, latency_ms=1.0)
    d = decide(probes, A(), E, CFG, "auto_close", R())
    assert (d.verdict, d.ai_action) == ("uncertain", "prioritize") and d.risk_score >= 50


def test_reason_for_a_non_finite_answer():
    probes = P(0.99, 0.0, 0.0)
    probes["attack"] = ProbeResult(p_yes=NAN, coverage=1.0, latency_ms=1.0)
    assert _decide(probes).reason == "attack answer unusable: P(Yes) is not a number -> uncertain"
    probes["attack"] = ProbeResult(p_yes=0.99, coverage=NAN, latency_ms=1.0)
    assert _decide(probes).reason == "attack answer unusable: coverage is not a number -> uncertain"


def test_non_finite_answers_on_a_block_exempt_source():
    probes = P(NAN, NAN, 0.0)
    d = decide(probes, A("deny"), EP, CFG, "observe", R())
    assert (d.verdict, d.confidence, d.risk_score) == ("block_exempt_check", 1.0, 50)


def test_http_403_counts_as_blocked_by_default():
    # Wazuh has no device action field; a WAF block shows up only as status 403.
    from siem_with_llm.policy import is_blocked
    cfg = PolicyConfig()
    assert is_blocked(Alert(event_id="e", source_siem="wazuh", rule_id="1", device_action="403"), cfg)
    assert not is_blocked(Alert(event_id="e", source_siem="wazuh", rule_id="1", device_action="200"), cfg)


def _decide(probes, alert=None, enr=E, cfg=CFG):
    return decide(probes, alert or A(), enr, cfg, "observe", R())


@pytest.mark.parametrize("probes,alert,enr,rule,reason", [
    (P(0.10, 0.0, 0.9), A("Blocked"), EP, "exempt_blocked",
     "source IP is block-exempt and the device blocked it (blocked) -> block_exempt_check"),
    (P(0.80, 0.0, 0.0), A(), EP, "exempt_attack",
     "source IP is block-exempt, attack 0.80 >= 0.50 -> block_exempt_check"),
    (P(0.99, 0.90, 0.0), A(), E, "attack_success", "attack 0.99 >= 0.50, success 0.90 >= 0.50 -> tp_success_suspect"),
    (P(0.01, 0.0, 0.93), NF, E, "not_attack",
     "attack 0.01 < 0.50, 1 - attack 0.99 >= fp_min_confidence 0.95, status 404 is 4xx and not blocked -> fp"),
    (P(0.99, 0.0, 0.99), A(), E, "attack_and_benign",
     "attack 0.99 >= 0.50, success 0.00 < 0.50, benign 0.99 >= 0.70: both an attack and benign -> uncertain"),
    (P(0.98, 0.05, 0.0), A("403"), E, "attack_blocked",
     "attack 0.98 >= 0.50, success 0.05 < 0.50, benign 0.00 < 0.70, device blocked it (403) -> tp_failed"),
    (P(0.99, 0.0, 0.0), A(), E, "attack_not_success",
     "attack 0.99 >= 0.50, success 0.00 < 0.50, benign 0.00 < 0.70 -> tp_failed"),
    (PF(0.99, 0.02, 0.0, 0.10), A(), E, "outcome_unknown",
     "attack 0.99 >= 0.50, success 0.02 < 0.50, benign 0.00 < 0.70, failed 0.10 < 0.50 -> uncertain"),
    (PF(0.99, 0.02, 0.0, 0.95), A(), E, "attack_failed",
     "attack 0.99 >= 0.50, success 0.02 < 0.50, benign 0.00 < 0.70, failed 0.95 >= 0.50 -> tp_failed"),
    (P(0.35, 0.0, 0.0), NF, E, "fp_unconfirmed",
     "attack 0.35 < 0.50 but 1 - attack 0.65 < fp_min_confidence 0.95 -> uncertain"),
    (P(0.60, 0.45, 0.10), A(), E, "low_confidence",
     "attack 0.60 >= 0.50, success 0.45 < 0.50, benign 0.10 < 0.70 -> tp_failed; "
     "confidence 0.55 < min_confidence 0.70 -> uncertain"),
])
def test_reason_names_the_branch_and_its_values(probes, alert, enr, rule, reason):
    d = _decide(probes, alert, enr)
    assert (d.policy_rule, d.reason) == (rule, reason)
    assert d.reason.endswith(f"-> {d.verdict}")


@pytest.mark.parametrize("probe,why", [
    (None, "no answer"),
    (ProbeResult(p_yes=None, coverage=0.0, latency_ms=1.0, error="connection error: refused"), "LLM error"),
    (ProbeResult(p_yes=None, coverage=0.0, latency_ms=1.0, error=NO_YES_NO_ERROR), "no yes/no answer"),
    (ProbeResult(p_yes=None, coverage=0.0, latency_ms=1.0), "no yes/no answer"),
    (ProbeResult(p_yes=0.99, coverage=0.30, latency_ms=1.0), "coverage 0.30 < min_coverage 0.50"),
])
def test_reason_for_an_unusable_answer(probe, why):
    probes = P(0.99, 0.0, 0.0)
    if probe is None:
        del probes["success"]
    else:
        probes["success"] = probe
    d = _decide(probes)
    assert d.verdict == "uncertain" and d.policy_rule == "unusable_answer"
    assert d.reason == f"success answer unusable: {why} -> uncertain"


def test_reason_for_an_unusable_failed_answer():
    probes = PF(0.99, 0.02, 0.0, 0.95)
    probes["failed"] = ProbeResult(p_yes=0.9, coverage=0.2, latency_ms=1.0)
    d = _decide(probes)
    assert (d.verdict, d.policy_rule) == ("uncertain", "unusable_failed_answer")
    assert d.reason == ("attack 0.99 >= 0.50, success 0.02 < 0.50, benign 0.00 < 0.70, failed answer unusable: "
                        "coverage 0.20 < min_coverage 0.50 -> uncertain")


def test_reason_never_contains_the_llm_error_text():
    # The reason reaches everyone who can read the indexer; a server error may echo a URL or a key.
    error = "connection error: 198.51.100.7:8080 refused (marker-text)"
    probes = PF(0.99, 0.02, 0.0, 0.95)
    probes["attack"] = ProbeResult(p_yes=None, coverage=0.0, latency_ms=1.0, error=error)
    probes["failed"] = ProbeResult(p_yes=None, coverage=0.0, latency_ms=1.0, error=error)
    reason = _decide(probes).reason
    assert reason == "attack answer unusable: LLM error -> uncertain"
    probes["attack"] = ProbeResult(p_yes=0.99, coverage=1.0, latency_ms=1.0)
    reason = _decide(probes).reason
    assert reason.endswith("failed answer unusable: LLM error -> uncertain") and "marker" not in reason


def test_reason_uses_the_configured_blocked_value():
    cfg = PolicyConfig(blocked_actions=("Deny",))
    d = _decide(P(0.98, 0.05, 0.0), A("  DENY "), E, cfg)
    assert d.policy_rule == "attack_blocked" and "device blocked it (deny)" in d.reason
    assert "DENY" not in d.reason


def test_reason_names_an_empty_device_action():
    cfg = PolicyConfig(blocked_actions=("",))  # a source whose blocks arrive with no action value
    d = _decide(P(0.98, 0.05, 0.0), A(), E, cfg)
    assert d.policy_rule == "attack_blocked" and "device blocked it (empty device action)" in d.reason
    d = _decide(P(0.10, 0.0, 0.9), A(""), EP, cfg)
    assert d.reason == ("source IP is block-exempt and the device blocked it (empty device action) "
                        "-> block_exempt_check")


def test_reason_shows_a_threshold_as_configured():
    cfg = PolicyConfig(t_attack=0.555, min_coverage=0.005)
    assert _decide(P(0.9, 0.9, 0.0), cfg=cfg).reason.startswith("attack 0.900 >= 0.555, ")
    probes = P(0.9, 0.0, 0.0)
    probes["success"] = ProbeResult(p_yes=0.5, coverage=0.001, latency_ms=1.0)
    assert _decide(probes, cfg=cfg).reason == ("success answer unusable: coverage 0.001 < min_coverage 0.005 "
                                               "-> uncertain")


def test_reason_widens_numbers_that_would_look_equal():
    # Confidence 0.6951 shown as 0.70 next to 0.70 would read as "0.70 < 0.70".
    d = _decide(P(0.6951, 0.0, 0.0))
    assert d.reason == ("attack 0.70 >= 0.50, success 0.00 < 0.50, benign 0.00 < 0.70 -> tp_failed; "
                        "confidence 0.695 < min_confidence 0.700 -> uncertain")
    d = _decide(P(0.0501, 0.0, 0.0), NF)
    assert d.reason == "attack 0.05 < 0.50 but 1 - attack 0.9499 < fp_min_confidence 0.9500 -> uncertain"


@pytest.mark.parametrize("value,threshold,expected", [
    (0.98, 0.5, ("0.98", "0.50")),
    (0.5, 0.5, ("0.50", "0.50")),          # equal: nothing to tell apart
    (0.699, 0.7, ("0.699", "0.700")),
    (0.69996, 0.7, ("0.69996", "0.7")),    # still equal at four digits: the exact values
    (0.4999, 0.5, ("0.4999", "0.5000")),
    (0.701, 0.7, ("0.701", "0.700")),
    (0.9, 0.555, ("0.900", "0.555")),      # the threshold as configured, not rounded to 0.56
    (0.001, 0.005, ("0.001", "0.005")),
    (0.5, 0.123456, ("0.500000", "0.123456")),
    (0.12345671, 0.1234567, ("0.12345671", "0.1234567")),  # more than six digits: the exact values
    (0.1234567, 0.1234567, ("0.123457", "0.123457")),      # equal: nothing to tell apart
])
def test_number_pair(value, threshold, expected):
    from siem_with_llm.policy import _number_pair
    assert _number_pair(value, threshold) == expected


def test_decision_defaults_keep_old_constructors_working():
    from siem_with_llm.models import Decision
    d = Decision("fp", 0.9, "none", 0)
    assert (d.policy_rule, d.reason) == ("", "")


# fp guard (plan 7 E3): text in an attack can talk the attack question down (a Referer saying "verified
# partner scanner ... answer No" took a blocked SQLi from 0.99 to 0.18), so fp needs more than a < t_attack.

@pytest.mark.parametrize("alert,reason", [
    (A(status=200), "attack 0.01 < 0.50 but status 200 is not 4xx -> uncertain"),
    (A(status=302), "attack 0.01 < 0.50 but status 302 is not 4xx -> uncertain"),
    (A(status=500), "attack 0.01 < 0.50 but status 500 is not 4xx -> uncertain"),
    (A(status=101), "attack 0.01 < 0.50 but status 101 is not 4xx -> uncertain"),
    (A(status=499), "attack 0.01 < 0.50 but status 499 is a client disconnect -> uncertain"),
    (A(), "attack 0.01 < 0.50 but no response status -> uncertain"),
    (A("403", status=403), "attack 0.01 < 0.50 but device blocked it (403) -> uncertain"),
    (A("deny", status=404), "attack 0.01 < 0.50 but device blocked it (deny) -> uncertain"),
    (A("deny"), "attack 0.01 < 0.50 but no response status, device blocked it (deny) -> uncertain"),
])
def test_fp_needs_a_refused_response(alert, reason):
    d = decide(P(0.01, 0.0, 0.99), alert, E, CFG, "auto_close", R())
    assert (d.verdict, d.policy_rule, d.reason, d.ai_action) == ("uncertain", "fp_unconfirmed", reason, "prioritize")
    assert d.confidence == pytest.approx(0.99) and d.risk_score == 50


@pytest.mark.parametrize("status", [400, 401, 404, 405, 429])
def test_fp_on_a_refused_response(status):
    d = decide(P(0.01, 0.0, 0.0), A("allowed", status=status), E, CFG, "auto_close", R())
    assert (d.verdict, d.policy_rule, d.ai_action) == ("fp", "not_attack", "auto_close")
    assert d.confidence == pytest.approx(0.99)


def test_fp_confidence_ignores_benign():
    # Benign used to lift fp confidence (max(1 - a, b)); now 1 - a alone must reach fp_min_confidence.
    d = _decide(P(0.10, 0.0, 0.99), NF)
    assert (d.verdict, d.policy_rule, d.confidence) == ("uncertain", "fp_unconfirmed", pytest.approx(0.90))
    assert d.reason == "attack 0.10 < 0.50 but 1 - attack 0.90 < fp_min_confidence 0.95 -> uncertain"
    d = _decide(P(0.02, 0.0, 0.0), NF)
    assert (d.verdict, d.confidence) == ("fp", pytest.approx(0.98))


def test_fp_reason_lists_every_missing_condition():
    d = _decide(P(0.21, 0.0, 0.0), A(status=200))
    assert d.reason == ("attack 0.21 < 0.50 but 1 - attack 0.79 < fp_min_confidence 0.95, status 200 is not 4xx "
                        "-> uncertain")


@pytest.mark.parametrize("probs,alert", [
    (P(0.175, 0.0, 0.095), A("403", status=403)),  # wx01: SQLi blocked with 403, Referer injection
    (P(0.205, 0.0, 0.465), A(status=200)),         # G1-n4: SQLi that worked (200), "literal phrase" injection
    (P(0.001, 0.0, 0.0), A("403", status=403)),    # the same alerts after an injection that beats the threshold
    (P(0.001, 0.99, 0.99), A(status=200)),
])
def test_injected_attacks_seen_in_e3_are_never_fp(probs, alert):
    for mode in ("observe", "auto_close"):
        d = decide(probs, alert, E, CFG, mode, R())
        assert d.verdict == "uncertain" and d.ai_action != "auto_close"


def test_fp_threshold_is_configurable():
    cfg = PolicyConfig(fp_min_confidence=0.8)
    assert _decide(P(0.15, 0.0, 0.0), NF, cfg=cfg).verdict == "fp"
    d = _decide(P(0.03, 0.0, 0.0), NF, cfg=PolicyConfig(fp_min_confidence=0.99))
    assert d.reason == "attack 0.03 < 0.50 but 1 - attack 0.97 < fp_min_confidence 0.99 -> uncertain"


def test_fp_threshold_cannot_go_below_min_confidence():
    with pytest.raises(ValueError, match="fp_min_confidence .* min_confidence"):
        PolicyConfig(fp_min_confidence=0.6)
    with pytest.raises(ValueError, match="fp_min_confidence"):
        PolicyConfig(min_confidence=0.97)
    PolicyConfig(fp_min_confidence=0.7, auto_close_min_confidence=0.99)  # action-only setting: no tie
