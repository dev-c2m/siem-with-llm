import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from siem_with_llm.backends.fake import FakeBackend
from siem_with_llm.engine import Judge
from siem_with_llm.enrich import Enricher
from siem_with_llm.mapping import Mapping, load_mapping
from siem_with_llm.metrics import Counters, render_prometheus
from siem_with_llm.modes import PromotionConfig, RuleModes
from siem_with_llm.policy import PolicyConfig
from siem_with_llm.questions import load_pack
from siem_with_llm.store import JudgmentRecord, Store
from siem_with_llm.wazuh_indexer import target_indices
from siem_with_llm.worker import SRC_KEEP_S, Worker

ROOT = Path(__file__).parents[1]
NOW = datetime(2026, 11, 18, 1, 0, tzinfo=timezone.utc)


class ListSink:
    name = "list"

    def __init__(self):
        self.records = []

    def write(self, r):
        self.records.append(r)

    def close(self):
        pass


class BrokenSink:
    name = "broken"

    def write(self, r):
        raise OSError("disk full")

    def close(self):
        pass


def by_question(a, s, b, f=0.99):
    answers = {"attack": a, "success": s, "benign": b, "failed": f}
    texts = {q.text: q.key for q in load_pack(ROOT / "question_packs" / "web.yaml").questions}
    return lambda msgs: answers[next(k for t, k in texts.items() if t in msgs[-1]["content"])]


def make(tmp_path, answer, sinks, policy=PolicyConfig()):
    store = Store(tmp_path / "s.db")
    modes = RuleModes(store, PromotionConfig())
    judge = Judge(load_pack(ROOT / "question_packs" / "web.yaml"), FakeBackend(answer), Enricher([]), policy)
    c = Counters()
    w = Worker(store, judge, {"generic": load_mapping(ROOT / "mappings" / "generic.yaml")}, modes, sinks, c,
               now=lambda: NOW)
    return store, modes, c, w


def put(store, eid, received=NOW, source="generic", rule="31103", status=None):
    event = {"id": eid, "rule_id": rule, "src_ip": "203.0.113.5"}
    if status is not None:
        event["status"] = status
    store.enqueue(source, eid, rule, event, received)


REFUSED = 404  # an fp also needs a response that shows the server turned the request away


def test_process_judges_and_outputs(tmp_path):
    sink = ListSink()
    store, _, c, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [sink])
    for i in range(3):
        put(store, f"e{i}")
    assert w.process_once() == 3 and w.process_once() == 0
    assert [r["verdict"] for r in sink.records] == ["tp_failed"] * 3 and c.judged == {"tp_failed": 3}
    assert store.get_judgment("generic", "e1").mode == "observe" and store.pending_count() == 0


def test_stale_and_unmappable_are_unjudged(tmp_path):
    def never(msgs):
        raise AssertionError("the LLM must not be called")

    sink = ListSink()
    store, _, c, w = make(tmp_path, never, [sink])
    put(store, "old", received=NOW - timedelta(seconds=601))
    put(store, "ghost", source="removed")
    assert w.process_once() == 2
    assert {(r["event_id"], r["verdict"], r["ai_action"]) for r in sink.records} == {
        ("old", "unjudged", "none"), ("ghost", "unjudged", "none")}
    assert sum(c.unjudged.values()) == 2



def test_unjudged_reasons_and_wait_are_counted(tmp_path):
    store, _, c, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [ListSink()])
    put(store, "fresh", received=NOW - timedelta(seconds=40))
    put(store, "old", received=NOW - timedelta(seconds=601))
    put(store, "nomap", source="other")
    w.process_once()
    assert c.unjudged == {"stale": 1, "no_mapping": 1, "mapping_failed": 0}
    wait = c.snapshot()["wait"]
    assert wait["count"] == 1 and wait["sum"] == 40.0


def test_judgment_records_say_why(tmp_path):
    sink = ListSink()
    store, _, _, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [sink])
    put(store, "e1")
    w.process_once()
    out = sink.records[0]
    assert out["policy_rule"] == "attack_failed"
    assert out["reason"] == ("attack 0.99 >= 0.50, success 0.00 < 0.50, benign 0.00 < 0.70, failed 0.99 >= 0.50 "
                             "-> tp_failed")
    saved = store.get_judgment("generic", "e1")
    assert (saved.policy_rule, saved.reason) == (out["policy_rule"], out["reason"])


def test_unjudged_records_say_why(tmp_path):
    sink = ListSink()
    store, _, _, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [sink])
    put(store, "old", received=NOW - timedelta(seconds=601))
    put(store, "nomap", source="other")
    store.enqueue("generic", "broken", "31103", {"id": "broken"}, NOW)  # no rule_id: normalize fails
    w.process_once()
    why = {r["event_id"]: (r["policy_rule"], r["reason"]) for r in sink.records}
    assert why["old"] == ("stale", "queued longer than max_age_s 600 s -> unjudged")
    assert why["nomap"] == ("no_mapping", "no mapping for this source -> unjudged")
    rule, reason = why["broken"]
    assert rule == "mapping_failed" and reason.startswith("mapping failed (") and reason.endswith(") -> unjudged")
    assert "broken" not in reason  # the exception type only, never its message with alert values
    saved = store.get_judgment("other", "nomap")
    assert (saved.policy_rule, saved.reason) == why["nomap"]


def test_unmappable_event_is_counted_as_mapping_failed(tmp_path):
    store, _, c, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [ListSink()])
    store.enqueue("generic", "broken", "31103", {"id": "broken"}, NOW)  # no rule_id: normalize fails
    w.process_once()
    assert c.unjudged["mapping_failed"] == 1 and c.snapshot()["wait"]["count"] == 0


def _recording(prompts):
    def answer(msgs):
        prompts.append(msgs[-1]["content"])
        return by_question(0.99, 0.0, 0.0)(msgs)
    return answer


def _put_src(store, eid, received=NOW, alert_ts=NOW, ip="203.0.113.5"):
    store.enqueue("generic", eid, "31103", {"id": eid, "rule_id": "31103", "src_ip": ip}, received,
                  src_ip=ip, alert_ts=alert_ts)


def test_src_alerts_counts_queued_and_stale_alerts(tmp_path):
    prompts = []
    store, _, _, w = make(tmp_path, _recording(prompts), [ListSink()])
    w.batch_size = 1
    _put_src(store, "e0", received=NOW - timedelta(seconds=700))  # too old: unjudged, still counted
    for i in range(1, 4):
        _put_src(store, f"e{i}", received=NOW - timedelta(seconds=1))
    w.process_once()
    assert prompts and all("src_alerts=4" in p for p in prompts)


def test_src_alerts_survive_a_restart(tmp_path):
    prompts = []
    store, _, _, w = make(tmp_path, _recording(prompts), [ListSink()])
    w.batch_size = 1
    for i in range(3):
        _put_src(store, f"e{i}", received=NOW - timedelta(seconds=i))
    w.process_once()
    store.close()
    store2, _, _, w2 = make(tmp_path, _recording(prompts), [ListSink()])
    w2.batch_size = 1
    w2.process_once()
    assert "src_alerts=3" in prompts[-1]


def test_event_from_before_v3_counts_itself(tmp_path):
    prompts = []
    store, _, _, w = make(tmp_path, _recording(prompts), [ListSink()])
    put(store, "legacy")  # queued without src_ip / alert_ts, like an event from before schema 3
    w.process_once()
    assert prompts and all("src_alerts=1" in p for p in prompts)


def test_alert_without_time_counts_by_received_time(tmp_path):
    prompts = []
    store, _, _, w = make(tmp_path, _recording(prompts), [ListSink()])
    w.batch_size = 1
    _put_src(store, "a", received=NOW - timedelta(seconds=10), alert_ts=None)
    _put_src(store, "b", received=NOW, alert_ts=None)
    w.process_once()
    assert "src_alerts=2" in prompts[0]

def test_mode_from_rule_modes(tmp_path):
    sink = ListSink()
    store, modes, _, w = make(tmp_path, by_question(0.0, 0.0, 0.99), [sink], PolicyConfig(review_sample_rate=0.0))
    modes.set_mode("generic", "31103", "auto_close", "analyst1", NOW, force=True, reason="test")
    put(store, "e1", status=REFUSED)
    w.process_once()
    assert (sink.records[0]["ai_action"], sink.records[0]["mode"]) == ("auto_close", "auto_close")


def test_sink_failure_does_not_lose_judgment(tmp_path):
    ok = ListSink()
    store, _, c, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [BrokenSink(), ok])
    put(store, "e1")
    put(store, "e2")
    w.process_once()
    assert store.get_judgment("generic", "e1") is not None and len(ok.records) == 2 and c.output_errors == 2


def test_render_prometheus():
    c = Counters()
    c.add_judged("fp", 120.0)
    c.add("accepted", 3)
    text = render_prometheus(c, pending=2)
    assert "siem_with_llm_queue_pending 2" in text and 'siem_with_llm_judged_total{verdict="fp"} 1' in text
    assert "siem_with_llm_ingest_accepted_total 3" in text and "siem_with_llm_judge_latency_ms_count 1" in text


def test_feedback_before_judgment_demotes(tmp_path):
    sink = ListSink()
    store, modes, _, w = make(tmp_path, by_question(0.0, 0.0, 0.99), [sink], PolicyConfig(review_sample_rate=0.0))
    modes.set_mode("generic", "31103", "auto_close", "analyst1", NOW, force=True, reason="test")
    store.upsert_feedback("generic", "e1", "tp_success", "analyst1", NOW)
    put(store, "e1", status=REFUSED)
    w.process_once()
    assert sink.records[0]["verdict"] == "fp" and modes.mode_for("generic", "31103") == "observe"
    assert store.list_audit(1)[0]["action"] == "auto_demote"


def test_demote_failure_does_not_lose_output(tmp_path):
    sink = ListSink()
    store, modes, _, w = make(tmp_path, by_question(0.0, 0.0, 0.99), [sink])
    store.upsert_feedback("generic", "e1", "tp_success", "analyst1", NOW)

    def broken(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")

    modes.auto_demote = broken
    put(store, "e1")
    put(store, "e2")
    assert w.process_once() == 2
    assert sorted(r["event_id"] for r in sink.records) == ["e1", "e2"] and store.pending_count() == 0


def test_failed_batch_returns_to_queue(tmp_path):
    store, _, _, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [ListSink()])
    put(store, "e1")
    real = store.save_judgment
    calls = []

    def flaky(rec):
        calls.append(rec.event_id)
        if len(calls) == 1:
            raise sqlite3.OperationalError("database is locked")
        real(rec)

    store.save_judgment = flaky
    with pytest.raises(sqlite3.OperationalError):
        w.process_once()
    assert w.process_once() == 1 and store.get_judgment("generic", "e1") is not None
    assert store.pending_count() == 0


def test_record_mode_is_the_mode_policy_used(tmp_path):
    sink = ListSink()
    store, modes, _, w = make(tmp_path, by_question(0.0, 0.0, 0.99), [sink], PolicyConfig(review_sample_rate=0.0))
    first = iter(["auto_close"])
    modes.mode_for = lambda source, rule_id: next(first, "observe")  # demoted while the batch was being judged
    put(store, "e1", status=REFUSED)
    w.process_once()
    assert (sink.records[0]["mode"], sink.records[0]["ai_action"]) == ("auto_close", "auto_close")


def test_stale_swept_first_then_newest_first(tmp_path):
    sink = ListSink()
    store, _, _, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [sink])
    w.batch_size = 2
    put(store, "old", received=NOW - timedelta(seconds=601))
    for i in range(3):
        put(store, f"n{i}", received=NOW - timedelta(seconds=30 - i))
    w.process_once()
    assert [(r["event_id"], r["verdict"]) for r in sink.records] == [
        ("old", "unjudged"), ("n2", "tp_failed"), ("n1", "tp_failed")]


def put_alert(store, eid, received, ip, level):
    raw = {"id": eid, "rule_id": "31103", "src_ip": ip, "level": level}
    store.enqueue("generic", eid, "31103", raw, received, src_ip=ip, level=level)


def test_burst_from_one_ip_does_not_bury_other_alerts(tmp_path):
    sink = ListSink()
    store, _, _, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [sink])
    w.batch_size = 4
    start = NOW - timedelta(seconds=60)
    for i in range(1000):
        put_alert(store, f"scan{i}", start + timedelta(milliseconds=50 * i), "203.0.113.10", 6)
    put_alert(store, "high", start + timedelta(seconds=1), "198.51.100.1", 12)
    put_alert(store, "other", start + timedelta(seconds=2), "198.51.100.2", 6)
    w.process_once()
    assert [r["event_id"] for r in sink.records] == ["high", "scan999", "other", "scan998"]


def test_alerts_past_max_age_are_not_claimed_for_the_llm(tmp_path):
    sink = ListSink()
    store, _, _, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [sink])
    put_alert(store, "old-high", NOW - timedelta(seconds=601), "198.51.100.1", 15)
    put_alert(store, "new-low", NOW - timedelta(seconds=5), "198.51.100.2", 3)
    w.process_once()
    assert [(r["event_id"], r["verdict"]) for r in sink.records] == [
        ("old-high", "unjudged"), ("new-low", "tp_failed")]


def test_output_uses_configured_labels(tmp_path):
    sink = ListSink()
    store, _, _, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [sink])
    w.verdict_labels = {"tp_failed": "label from config"}
    put(store, "e1")
    w.process_once()
    assert sink.records[0]["verdict_label"] == "label from config"


def test_judgment_keeps_alert_time(tmp_path):
    store, _, _, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [ListSink()])
    t = "2026-11-18T00:59:00+09:00"
    store.enqueue("generic", "e1", "31103", {"id": "e1", "rule_id": "31103", "timestamp": t}, NOW)
    store.enqueue("generic", "old", "31103", {"id": "old", "rule_id": "31103", "timestamp": t},
                  NOW - timedelta(hours=1))
    store.enqueue("generic", "bad", "31103", {"rule_id": "31103"}, NOW)  # no id: mapping fails
    w.process_once()
    expected = datetime.fromisoformat(t)
    assert store.get_judgment("generic", "e1").alert_time == expected
    old = store.get_judgment("generic", "old")
    assert old.verdict == "unjudged" and old.alert_time == expected
    assert store.get_judgment("generic", "bad").alert_time is None


class Ticks:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def _pruning_worker(tmp_path, retention_days):
    store, _, _, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [ListSink()])
    calls = []
    store.prune = lambda before: calls.append(before) or {"events": 0, "judgments": 0}
    ticks = Ticks()
    w.retention_days, w.monotonic = retention_days, ticks
    return w, calls, ticks


def test_worker_prunes_at_start_and_daily(tmp_path):
    w, calls, ticks = _pruning_worker(tmp_path, 30)
    w.process_once()
    ticks.t = 3600
    w.process_once()
    ticks.t = 86400
    w.process_once()
    assert calls == [NOW - timedelta(days=30)] * 2


def test_retention_zero_never_prunes(tmp_path):
    w, calls, ticks = _pruning_worker(tmp_path, 0)
    for t in (0, 86400, 2 * 86400):
        ticks.t = t
        w.process_once()
    assert calls == []


def test_stop_mid_batch_requeues_and_never_saves_twice(tmp_path):
    started, release = threading.Event(), threading.Event()

    def slow(msgs):
        started.set()
        release.wait(5)
        return 0.99

    store, _, _, w = make(tmp_path, slow, [ListSink()])
    store.enqueue("generic", "e1", "31103", {"id": "e1", "rule_id": "31103"}, NOW)
    t = threading.Thread(target=w.process_once)
    t.start()
    assert started.wait(5)
    # The service stopped waiting for the worker and exited: the next start puts the event back in the queue.
    restarted = Store(tmp_path / "s.db")
    assert restarted.reset_processing() == 1 and restarted.get_judgment("generic", "e1") is None
    # If the old worker still finishes, its judgment marks the requeued event done, so it is not judged again.
    release.set()
    t.join(5)
    assert restarted.get_judgment("generic", "e1") is not None and restarted.pending_count() == 0


def test_wazuh_offset_time_reaches_the_utc_day_index(tmp_path):
    raw = json.loads((ROOT / "tests/fixtures/wazuh/accesslog.json").read_text(encoding="utf-8"))
    raw["timestamp"] = "2026-11-18T08:59:59.999+0900"  # Wazuh's format; 23:59:59.999 UTC the day before
    sink = ListSink()
    store = Store(tmp_path / "s.db")
    judge = Judge(load_pack(ROOT / "question_packs" / "web.yaml"), FakeBackend(lambda m: 0.99), Enricher([]),
                  PolicyConfig())
    w = Worker(store, judge, {"wazuh": load_mapping(ROOT / "mappings" / "wazuh.yaml")},
               RuleModes(store, PromotionConfig()), [sink], Counters(), now=lambda: NOW)
    store.enqueue("wazuh", str(raw["id"]), raw["rule"]["id"], raw, NOW)
    w.process_once()
    assert target_indices("wazuh-alerts-4.x-*", sink.records[0]["alert_time"]) == \
        "wazuh-alerts-4.x-2026.11.17,wazuh-alerts-4.x-2026.11.16"


def _version_worker(tmp_path, model="m1", policy=PolicyConfig()):
    store = Store(tmp_path / "s.db")
    modes = RuleModes(store, PromotionConfig())
    judge = Judge(load_pack(ROOT / "question_packs" / "web.yaml"),
                  FakeBackend(by_question(0.99, 0.0, 0.0), model_name=model), Enricher([]), policy)
    w = Worker(store, judge, {"generic": load_mapping(ROOT / "mappings" / "generic.yaml")}, modes, [], Counters(),
               now=lambda: NOW)
    return store, modes, w


def _promote(modes, rule="31103"):
    modes.set_mode("generic", rule, "auto_close", "analyst1", NOW, force=True, reason="pilot")


def test_judgments_record_the_judge_version(tmp_path):
    store, _, w = _version_worker(tmp_path)
    put(store, "e1")
    w.process_once()
    assert store.get_judgment("generic", "e1").judge_version == w.judge.version


def test_judge_change_demotes_auto_close_rules(tmp_path):
    store, modes, w = _version_worker(tmp_path)
    put(store, "e1")
    w.process_once()
    _promote(modes)
    modes.set_mode("generic", "31104", "prioritize", "analyst1", NOW)
    store.close()
    store, modes, w = _version_worker(tmp_path, model="m2")
    put(store, "e2")
    w.process_once()
    assert modes.mode_for("generic", "31103") == "observe" and modes.mode_for("generic", "31104") == "prioritize"
    a = store.list_audit(1)[0]
    assert a["action"] == "auto_demote" and a["detail"]["reason"] == "judge changed"
    assert store.get_judgment("generic", "e2").mode == "observe"  # judged after the demotion


def test_same_judge_keeps_auto_close(tmp_path):
    store, modes, w = _version_worker(tmp_path)
    put(store, "e1")
    w.process_once()
    _promote(modes)
    store.close()
    store, modes, w = _version_worker(tmp_path)
    put(store, "e2")
    w.process_once()
    assert modes.mode_for("generic", "31103") == "auto_close"


def test_unknown_model_name_does_not_demote_but_config_change_does(tmp_path):
    store, modes, w = _version_worker(tmp_path)
    put(store, "e1")
    w.process_once()
    _promote(modes)
    store.close()
    store, modes, w = _version_worker(tmp_path, model="unknown")  # LLM server not reachable at start
    put(store, "e2")
    w.process_once()
    assert modes.mode_for("generic", "31103") == "auto_close"
    store.close()
    store, modes, w = _version_worker(tmp_path, model="unknown", policy=PolicyConfig(t_attack=0.6))
    put(store, "e3")
    w.process_once()
    assert modes.mode_for("generic", "31103") == "observe"


def test_db_from_before_judge_versions_demotes_auto_close(tmp_path):
    store, modes, w = _version_worker(tmp_path)
    store.save_judgment(JudgmentRecord("generic", "old", "31103", "fp", 0.99, "auto_close", 1, "auto_close", {},
                                       "m0", 1.0, NOW))
    _promote(modes)
    put(store, "e1")
    w.process_once()
    assert modes.mode_for("generic", "31103") == "observe"


def test_bare_feedback_sent_before_the_judgment_is_linked(tmp_path):
    scoped = Mapping(name="w", source_siem="wazuh", event_id="id", fields={"rule_id": "rule_id", "status": "status"},
                     untrusted=(), event_id_scope=("manager",))
    store = Store(tmp_path / "s.db")
    modes = RuleModes(store, PromotionConfig())
    judge = Judge(load_pack(ROOT / "question_packs" / "web.yaml"), FakeBackend(by_question(0.0, 0.0, 0.99)),
                  Enricher([]), PolicyConfig())
    w = Worker(store, judge, {"w": scoped}, modes, [], Counters(), now=lambda: NOW)
    modes.set_mode("w", "31103", "auto_close", "analyst1", NOW, force=True, reason="pilot")
    store.upsert_feedback("w", "e1", "tp_failed", "analyst1", NOW)
    store.enqueue("w", "e1@node-1", "31103", {"id": "e1", "rule_id": "31103", "manager": "node-1", "status": REFUSED},
                  NOW)
    w.process_once()
    assert store.feedback_label("w", "e1@node-1") == "tp_failed" and store.feedback_label("w", "e1") is None
    assert modes.mode_for("w", "31103") == "observe"  # the fp verdict was a missed true positive


class Flaky:
    """LLM stand-in that refuses connections until `up` is set."""

    def __init__(self, answer):
        self.up = False
        self.calls = 0
        self._answer = answer

    def __call__(self, msgs):
        self.calls += 1
        if not self.up:
            raise ConnectionRefusedError("refused")
        return self._answer(msgs)


class Tick:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def _flaky_worker(tmp_path, now=lambda: NOW):
    flaky, tick = Flaky(by_question(0.99, 0.0, 0.0)), Tick()
    store = Store(tmp_path / "s.db")
    judge = Judge(load_pack(ROOT / "question_packs" / "web.yaml"), FakeBackend(flaky), Enricher([]), PolicyConfig())
    c = Counters()
    w = Worker(store, judge, {"generic": load_mapping(ROOT / "mappings" / "generic.yaml")},
               RuleModes(store, PromotionConfig()), [], c, now=now, monotonic=tick)
    return store, c, w, flaky, tick


def test_llm_down_puts_alerts_back_and_waits(tmp_path):
    store, c, w, flaky, tick = _flaky_worker(tmp_path)
    put(store, "e1")
    w.process_once()
    assert store.get_judgment("generic", "e1") is None and store.pending_count() == 1
    assert c.snapshot()["llm_errors"] == 1 and w.llm_up is False
    calls = flaky.calls
    w.process_once()  # still waiting: the LLM is not asked again yet
    assert flaky.calls == calls
    tick.t += 1.1
    w.process_once()
    assert flaky.calls > calls and store.pending_count() == 1  # tried again, still down
    flaky.up = True
    tick.t += 2.1
    w.process_once()
    assert store.get_judgment("generic", "e1").verdict == "tp_failed" and w.llm_up is True


def test_llm_errors_that_a_retry_cannot_fix_still_give_uncertain(tmp_path):
    sink = ListSink()

    def bad(msgs):
        raise ValueError("model returned nonsense")

    store, _, _, w = make(tmp_path, bad, [sink])
    put(store, "e1")
    w.process_once()
    assert store.get_judgment("generic", "e1").verdict == "uncertain" and store.pending_count() == 0


def test_alert_waiting_for_the_llm_expires_as_unjudged(tmp_path):
    clock = {"now": NOW}
    store, c, w, _, tick = _flaky_worker(tmp_path, now=lambda: clock["now"])
    put(store, "e1")
    w.process_once()
    clock["now"] = NOW + timedelta(seconds=w.max_age_s + 1)
    tick.t += 60
    w.process_once()
    assert store.get_judgment("generic", "e1").verdict == "unjudged"


def test_llm_outage_is_logged_once_and_recovery_once(tmp_path, caplog):
    store, _, w, flaky, tick = _flaky_worker(tmp_path)
    caplog.set_level("INFO", logger="siem_with_llm.worker")
    for i in range(3):
        put(store, f"e{i}")
        tick.t += 10
        w.process_once()
    down = [r for r in caplog.records if "LLM" in r.getMessage() and r.levelname == "WARNING"]
    assert len(down) == 1 and "refused" in down[0].getMessage()
    tick.t += 60
    w.process_once()
    assert len([r for r in caplog.records if "still failing" in r.getMessage()]) == 1
    flaky.up = True
    tick.t += 60
    w.process_once()
    assert any("answers again" in r.getMessage() for r in caplog.records)
    assert store.pending_count() == 0


def test_unencodable_src_ip_does_not_stall_the_batch(tmp_path):
    sink = ListSink()
    store, _, _, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [sink])
    _put_src(store, "bad", ip="203.0.113.5\ud800")
    _put_src(store, "good", ip="203.0.113.6")
    w.process_once()
    assert {r["event_id"] for r in sink.records} == {"bad", "good"}


def test_out_of_range_alert_time_does_not_stall_the_batch(tmp_path):
    sink = ListSink()
    store, _, _, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [sink])
    for eid, ts in (("future", "9999-12-31T23:59:59Z"), ("past", "0001-01-01T00:00:00Z")):
        store.enqueue("generic", eid, "31103", {"id": eid, "rule_id": "31103", "src_ip": "203.0.113.5",
                                                "timestamp": ts}, NOW, src_ip="203.0.113.5")
    w.process_once()
    assert {r["event_id"] for r in sink.records} == {"future", "past"}


def _done(store, eid):
    store.save_judgment(JudgmentRecord("generic", eid, "31103", "fp", 0.9, "none", 0, "observe", {}, "m", 1.0, NOW))


def test_src_ip_of_finished_events_is_cleared_after_the_window(tmp_path):
    store, _, _, w = make(tmp_path, by_question(0.99, 0.0, 0.0), [ListSink()])
    _put_src(store, "old", received=NOW - timedelta(seconds=SRC_KEEP_S + 1))
    _put_src(store, "recent", received=NOW - timedelta(seconds=SRC_KEEP_S - 60))
    _done(store, "old")
    _done(store, "recent")
    w.process_once()
    rows = {r["event_id"]: (r["src_ip"], r["alert_ts"])
            for r in store._query("SELECT event_id, src_ip, alert_ts FROM events")}
    assert rows["old"] == (None, None) and rows["recent"][0] == "203.0.113.5"
