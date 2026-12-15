import dataclasses
import re
import threading
import time
from pathlib import Path

from siem_with_llm.backends.fake import FakeBackend
from siem_with_llm.engine import Judge, plan_prompts
from siem_with_llm.enrich import Enricher
from siem_with_llm.mapping import load_mapping, normalize
from siem_with_llm.policy import PolicyConfig
from siem_with_llm.prompt import render_alert
from siem_with_llm.questions import load_pack

ROOT = Path(__file__).parents[1]
PACK = load_pack(ROOT / "question_packs" / "web.yaml")
MAP = load_mapping(ROOT / "mappings" / "generic.yaml")


def by_question(a, s, b, f=0.99):
    """Fake LLM answer per question key, found by the question text the pack puts in the prompt."""
    answers = {"attack": a, "success": s, "benign": b, "failed": f}
    texts = {q.text: q.key for q in PACK.questions}

    def answer(msgs):
        return answers[next(k for t, k in texts.items() if t in msgs[-1]["content"])]
    return answer


def alerts(n):
    return [normalize({"id": f"e{i}", "rule_id": "31103", "src_ip": "203.0.113.5"}, MAP) for i in range(n)]


def test_judge_returns_in_order_with_decisions():
    j = Judge(PACK, FakeBackend(by_question(0.99, 0.0, 0.0)), Enricher([]), PolicyConfig())
    out = j.judge(alerts(3))
    assert [x.alert.event_id for x in out] == ["e0", "e1", "e2"]
    assert all(x.decision.verdict == "tp_failed" for x in out)
    assert set(out[0].probes) == {"attack", "success", "failed", "benign"}
    assert out[2].enrichment.src_alert_count == 3 and out[0].model == "fake"
    assert all(x.latency_ms >= 0 for x in out)


def test_mode_for_is_applied():
    j = Judge(PACK, FakeBackend(by_question(0.0, 0.0, 0.99)), Enricher([]),
              PolicyConfig(review_sample_rate=0.0))
    # 404: an fp also needs a response that shows the server turned the request away.
    refused = normalize({"id": "e0", "rule_id": "31103", "src_ip": "203.0.113.5", "status": 404}, MAP)
    out = j.judge([refused], mode_for=lambda a: "auto_close")
    assert out[0].decision.ai_action == "auto_close"


def test_backend_error_gives_uncertain():
    def boom(msgs):
        raise RuntimeError("down")

    out = Judge(PACK, FakeBackend(boom), Enricher([]), PolicyConfig()).judge(alerts(1))
    assert out[0].decision.verdict == "uncertain"


def test_backend_that_raises_does_not_crash():
    class Broken:
        model_name = "broken"

        def probe(self, messages):
            raise RuntimeError("bug in backend")

    out = Judge(PACK, Broken(), Enricher([]), PolicyConfig()).judge(alerts(2))
    assert [x.decision.verdict for x in out] == ["uncertain", "uncertain"]
    assert "bug in backend" in out[0].probes["attack"].error


def test_concurrency_limit():
    active, peak, lock = 0, 0, threading.Lock()

    def slow(msgs):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.02)
        with lock:
            active -= 1
        return 0.5

    Judge(PACK, FakeBackend(slow), Enricher([]), PolicyConfig(), concurrency=2).judge(alerts(4))
    assert peak == 2


def test_blocked_alert_skips_the_failed_question():
    asked = []
    answer = by_question(0.99, 0.0, 0.0)

    def record(msgs):
        asked.append(msgs[-1]["content"])
        return answer(msgs)

    blocked = normalize({"id": "b", "rule_id": "31103", "src_ip": "203.0.113.5", "device_action": "deny"}, MAP)
    out = Judge(PACK, FakeBackend(record), Enricher([]), PolicyConfig()).judge([blocked])
    assert set(out[0].probes) == {"attack", "success", "benign"} and len(asked) == 3
    assert out[0].decision.verdict == "tp_failed"


def _tracking_backend():
    """Records (thread, alert) per call; the alert is told apart by its description."""
    calls, lock = [], threading.Lock()
    answer = by_question(0.99, 0.0, 0.0)

    def probe(msgs):
        eid = re.search(r"desc=(d\d+)", msgs[-1]["content"]).group(1)
        with lock:
            calls.append((threading.get_ident(), eid))
        time.sleep(0.005)
        return answer(msgs)
    return FakeBackend(probe), calls


def tagged_alerts(n):
    return [normalize({"id": f"e{i}", "rule_id": "31103", "src_ip": "203.0.113.5", "description": f"d{i}"}, MAP)
            for i in range(n)]


def test_questions_of_one_alert_run_in_a_row_on_one_worker():
    # Same worker, back to back: llama.cpp can then reuse the slot that holds this alert's prompt.
    backend, calls = _tracking_backend()
    Judge(PACK, backend, Enricher([]), PolicyConfig(), concurrency=2).judge(tagged_alerts(6))
    for eid in {e for _, e in calls}:
        threads = {t for t, e in calls if e == eid}
        assert len(threads) == 1, eid
        seq = [e for t, e in calls if t in threads]
        first = seq.index(eid)
        assert seq[first:first + len(PACK.questions)] == [eid] * len(PACK.questions), eid


def test_few_alerts_still_ask_their_questions_in_parallel():
    # With fewer alerts than workers, asking in a row would only add latency.
    active, peak, lock = 0, 0, threading.Lock()

    def slow(msgs):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.02)
        with lock:
            active -= 1
        return 0.5

    Judge(PACK, FakeBackend(slow), Enricher([]), PolicyConfig(), concurrency=4).judge(alerts(1))
    assert peak == 4


def test_version_names_model_and_pack_and_changes_with_config():
    def judge(model="m1", policy=PolicyConfig(), pack=PACK):
        return Judge(pack, FakeBackend(by_question(0.9, 0.0, 0.0), model_name=model), Enricher([]), policy)

    base = judge()
    model, pack, digest = base.version.split("|")
    assert model == "m1" and pack == f"{PACK.name}@{PACK.version}" and digest == base.config_digest
    assert judge().version == base.version
    assert judge(model="m2").config_digest == base.config_digest and judge(model="m2").version != base.version
    assert judge(policy=PolicyConfig(t_attack=0.6)).config_digest != base.config_digest
    changed = dataclasses.replace(PACK, system_prompt=PACK.system_prompt + " Be brief.")
    assert judge(pack=changed).config_digest != base.config_digest


def test_settings_that_do_not_change_verdicts_keep_the_digest():
    def digest(policy):
        return Judge(PACK, FakeBackend(by_question(0.9, 0.0, 0.0)), Enricher([]), policy).config_digest

    assert digest(PolicyConfig(review_sample_rate=0.5, auto_close_min_confidence=0.99)) == digest(PolicyConfig())


def test_policy_logic_version_and_fp_threshold_change_the_digest(monkeypatch):
    from siem_with_llm import engine

    def digest(cfg=PolicyConfig()):
        return Judge(PACK, FakeBackend(by_question(0.9, 0.0, 0.0)), Enricher([]), cfg).config_digest

    base = digest()
    assert digest(PolicyConfig(fp_min_confidence=0.99)) != base
    monkeypatch.setattr(engine, "POLICY_VERSION", engine.POLICY_VERSION + 1)
    assert digest() != base


def test_given_src_count_is_used_and_not_remembered():
    prompts = []
    def answer(msgs):
        prompts.append(msgs[-1]["content"])
        return by_question(0.99, 0.0, 0.0)(msgs)
    enr = Enricher([])
    Judge(PACK, FakeBackend(answer), enr, PolicyConfig()).judge(alerts(2), src_count_for=lambda a: 7)
    assert enr.tracked_sources == 0 and prompts and all("src_alerts=7" in p for p in prompts)


def test_plan_prompts_skips_failed_for_blocked_alerts():
    blocked = normalize({"id": "b", "rule_id": "31103", "src_ip": "203.0.113.5", "device_action": "deny"}, MAP)
    plain = normalize({"id": "p", "rule_id": "31103", "src_ip": "203.0.113.5"}, MAP)
    plans = plan_prompts([blocked, plain], PACK, Enricher([]), PolicyConfig())
    assert [p.alert.event_id for p in plans] == ["b", "p"]
    assert plans[0].skipped == ("failed",) and "failed" not in [q.key for q in plans[0].questions]
    assert plans[1].skipped == () and [q.key for q in plans[1].questions] == [q.key for q in PACK.questions]
    assert plans[1].enrichment.src_alert_count == 2
    assert plans[0].text == render_alert(blocked, plans[0].enrichment)


def batched(a, s, b, f=0.99):
    """Fake LLM answers for questions asked together: one P(Yes) per question, in the order of the prompt."""
    answers = {"attack": a, "success": s, "benign": b, "failed": f}

    def answer(msgs):
        return [answers[k] for k in re.findall(r"^\d+\. (\w+): ", msgs[-1]["content"], re.M)]
    return answer


def test_batched_questions_send_one_request_per_alert_with_the_same_verdicts():
    calls = []
    answer = batched(0.99, 0.0, 0.0)

    def record(msgs):
        calls.append(msgs)
        return answer(msgs)

    one = Judge(PACK, FakeBackend(record), Enricher([]), PolicyConfig(), batch_questions=True).judge(alerts(3))
    each = Judge(PACK, FakeBackend(by_question(0.99, 0.0, 0.0)), Enricher([]), PolicyConfig()).judge(alerts(3))
    assert len(calls) == 3
    assert [x.decision for x in one] == [x.decision for x in each]
    assert {k: r.p_yes for k, r in one[0].probes.items()} == {"attack": 0.99, "success": 0.0, "failed": 0.99,
                                                              "benign": 0.0}
    assert all(x.latency_ms >= 0 for x in one)


def test_batched_questions_leave_out_skipped_questions():
    asked = []
    answer = batched(0.99, 0.0, 0.0)

    def record(msgs):
        asked.append(msgs[-1]["content"])
        return answer(msgs)

    blocked = normalize({"id": "b", "rule_id": "31103", "src_ip": "203.0.113.5", "device_action": "deny"}, MAP)
    out = Judge(PACK, FakeBackend(record), Enricher([]), PolicyConfig(), batch_questions=True).judge([blocked])
    assert len(asked) == 1 and "failed:" not in asked[0] and "(attack, success, benign)" in asked[0]
    assert set(out[0].probes) == {"attack", "success", "benign"} and out[0].decision.verdict == "tp_failed"


def test_batched_questions_with_a_missing_answer_are_uncertain():
    out = Judge(PACK, FakeBackend(lambda m: [0.99]), Enricher([]), PolicyConfig(),
                batch_questions=True).judge(alerts(1))
    assert out[0].probes["attack"].p_yes == 0.99 and out[0].probes["success"].p_yes is None
    assert out[0].decision.verdict == "uncertain"


def test_batched_backend_that_raises_or_breaks_its_contract_does_not_crash():
    class Broken:
        model_name = "broken"

        def __init__(self, result):
            self.result = result

        def probe_many(self, messages, n):
            if isinstance(self.result, Exception):
                raise self.result
            return self.result

    out = Judge(PACK, Broken(RuntimeError("bug in backend")), Enricher([]), PolicyConfig(),
                batch_questions=True).judge(alerts(2))
    assert [x.decision.verdict for x in out] == ["uncertain", "uncertain"]
    assert all("bug in backend" in r.error for r in out[0].probes.values())
    out = Judge(PACK, Broken([]), Enricher([]), PolicyConfig(), batch_questions=True).judge(alerts(1))
    assert out[0].decision.verdict == "uncertain" and "expected 4 answers, got 0" in out[0].probes["attack"].error


def test_batched_questions_respect_the_concurrency_limit():
    active, peak, lock = 0, 0, threading.Lock()

    def slow(msgs):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.02)
        with lock:
            active -= 1
        return 0.5

    Judge(PACK, FakeBackend(slow), Enricher([]), PolicyConfig(), concurrency=2, batch_questions=True).judge(alerts(5))
    assert peak == 2


def test_batching_questions_changes_the_digest_but_not_batching_keeps_it():
    def judge(**kw):
        return Judge(PACK, FakeBackend(by_question(0.9, 0.0, 0.0)), Enricher([]), PolicyConfig(), **kw)

    assert judge(batch_questions=False).config_digest == judge().config_digest
    assert judge(batch_questions=True).config_digest != judge().config_digest
