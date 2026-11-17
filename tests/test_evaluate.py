from siem_with_llm.evaluate import evaluate
from siem_with_llm.models import Alert, Decision, Enrichment, Judgment


def J(eid, verdict, ms):
    a = Alert(event_id=eid, source_siem="g", rule_id="1")
    return Judgment(alert=a, enrichment=Enrichment(None, 1, False), probes={},
                    decision=Decision(verdict, 0.9, "none", 0), latency_ms=ms, model="fake")


def test_metrics():
    js = [J("1", "tp_success_suspect", 100), J("2", "tp_failed", 200), J("3", "fp", 300),
          J("4", "fp", 400), J("5", "uncertain", 500), J("6", "tp_failed", 600)]
    labels = {"1": "tp_success", "2": "tp_failed", "3": "fp", "4": "tp_failed", "5": "tp_success",
              "6": "tp_success"}
    r = evaluate(js, labels)
    assert r.n == 6 and r.n_escalated == 1 and r.escalation_rate == 1 / 6
    assert r.accuracy_3class == 3 / 5
    assert r.accuracy_2class == 4 / 5
    assert r.fp_precision == 1 / 2
    assert r.missed_tp == 2 and sorted(r.missed_tp_ids) == ["4", "6"]
    assert r.latency_p50_ms == 300 and r.latency_p95_ms == 600
    assert r.confusion["tp_success"] == {"tp_success_suspect": 1, "uncertain": 1, "tp_failed": 1}


def test_all_escalated_gives_none():
    r = evaluate([J("1", "uncertain", 10)], {"1": "fp"})
    assert r.accuracy_3class is None and r.accuracy_2class is None and r.fp_precision is None
    assert evaluate([], {}).n == 0
