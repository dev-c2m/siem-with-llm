import random

import pytest

from siem_with_llm.models import Alert, Enrichment, ProbeResult
from siem_with_llm.policy import PolicyConfig, decide

CFG = PolicyConfig()


def P(a, s, b):
    return {k: ProbeResult(p_yes=v, coverage=1.0, latency_ms=1.0) for k, v in
            (("attack", a), ("success", s), ("benign", b))}


def A(device_action=None):
    return Alert(event_id="e", source_siem="g", rule_id="1", src_ip="198.51.100.3",
                 device_action=device_action)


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
    d = decide(probs, A(), E, CFG, "observe", R())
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
    assert decide(P(0.0, 0.0, 0.97), A(), E, CFG, "auto_close", R()).ai_action == "auto_close"
    assert decide(P(0.10, 0.0, 0.80), A(), E, CFG, "auto_close", R()).ai_action == "prioritize"
    # A blocked attack (tp_failed) is never auto-closed, however confident.
    assert decide(P(0.99, 0.0, 0.0), A("blocked"), E, CFG, "auto_close", R()).ai_action == "prioritize"


def test_benign_never_overrides_a_likely_attack():
    d = decide(P(0.99, 0.0, 0.99), A(), E, CFG, "auto_close", R())
    assert (d.verdict, d.ai_action) == ("uncertain", "prioritize") and d.risk_score >= 50


def test_review_sample_rate():
    rng = random.Random(1)
    actions = [decide(P(0.0, 0.0, 0.99), A(), E, CFG, "auto_close", rng).ai_action for _ in range(5000)]
    rate = actions.count("review_sample") / len(actions)
    assert 0.01 < rate < 0.03 and set(actions) == {"auto_close", "review_sample"}


def test_risk_score_and_unknown_mode():
    assert decide(P(0.99, 0.90, 0.0), A(), E, CFG, "prioritize", R()).risk_score == 94
    assert decide(P(0.0, 0.0, 0.99), A(), E, CFG, "prioritize", R()).risk_score == 0
    assert decide(P(0.46, 0.30, 0.50), A(), E, CFG, "prioritize", R()).risk_score == 50
    with pytest.raises(ValueError):
        decide(P(0.5, 0.5, 0.5), A(), E, CFG, "bogus", R())


def PF(a, s, b, f):
    probes = P(a, s, b)
    probes["failed"] = ProbeResult(p_yes=f, coverage=1.0, latency_ms=1.0)
    return probes


@pytest.mark.parametrize("probs,device_action,verdict", [
    (PF(0.99, 0.02, 0.0, 0.95), None, "tp_failed"),       # the log shows it was blocked or did not work
    (PF(0.99, 0.02, 0.0, 0.10), None, "uncertain"),       # no evidence either way: outcome unknown
    (PF(0.99, 0.02, 0.0, 0.10), "deny", "tp_failed"),     # the device says it blocked the request
    (PF(0.99, 0.95, 0.0, 0.10), None, "tp_success_suspect"),
    (PF(0.02, 0.0, 0.9, 0.0), None, "fp"),
])
def test_failed_question_decides_the_outcome(probs, device_action, verdict):
    assert decide(probs, A(device_action), E, CFG, "observe", R()).verdict == verdict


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


@pytest.mark.parametrize("field", ["t_attack", "t_failed", "min_confidence", "review_sample_rate"])
def test_thresholds_must_be_probabilities(field):
    with pytest.raises(ValueError, match=field):
        PolicyConfig(**{field: 1.5})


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
