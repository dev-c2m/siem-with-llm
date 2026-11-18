import threading
import time
from pathlib import Path

from siem_with_llm.backends.fake import FakeBackend
from siem_with_llm.engine import Judge
from siem_with_llm.enrich import Enricher
from siem_with_llm.mapping import load_mapping, normalize
from siem_with_llm.policy import PolicyConfig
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
    out = j.judge(alerts(1), mode_for=lambda a: "auto_close")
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
