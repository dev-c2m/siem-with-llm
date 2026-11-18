from datetime import datetime, timedelta, timezone

from siem_with_llm.store import JudgmentRecord, Store

T0 = datetime(2026, 11, 18, tzinfo=timezone.utc)


def rec(eid, verdict="fp", source="generic", rule="1"):
    return JudgmentRecord(source=source, event_id=eid, rule_id=rule, verdict=verdict, confidence=0.9,
                          ai_action="none", risk_score=10, mode="observe", probs={"attack": 0.1, "success": None},
                          model="fake", latency_ms=5.0, judged_at=T0)


def test_enqueue_is_idempotent(tmp_path):
    s = Store(tmp_path / "s.db")
    assert s.enqueue("generic", "e1", "1", {"id": "e1"}, T0) is True
    assert s.enqueue("generic", "e1", "1", {"id": "e1"}, T0) is False
    assert s.enqueue("other", "e1", "1", {"id": "e1"}, T0) is True
    assert s.pending_count() == 2


def test_claim_batch_oldest_first_and_exclusive(tmp_path):
    s = Store(tmp_path / "s.db")
    for i in (2, 0, 1):
        s.enqueue("generic", f"e{i}", "1", {"id": f"e{i}"}, T0 + timedelta(seconds=i))
    b = s.claim_batch(2)
    assert [q.event_id for q in b] == ["e0", "e1"] and b[0].raw == {"id": "e0"} and b[0].received_at == T0
    assert [q.event_id for q in s.claim_batch(5)] == ["e2"] and s.claim_batch(5) == []
    assert s.pending_count() == 3


def test_reset_processing_after_crash(tmp_path):
    p = tmp_path / "s.db"
    s = Store(p)
    s.enqueue("generic", "e1", "1", {"id": "e1"}, T0)
    s.claim_batch(1)
    s.close()
    s2 = Store(p)
    assert s2.reset_processing() == 1 and [q.event_id for q in s2.claim_batch(1)] == ["e1"]


def test_save_judgment_marks_done_and_clears_raw(tmp_path):
    s = Store(tmp_path / "s.db")
    s.enqueue("generic", "e1", "1", {"id": "e1"}, T0)
    s.claim_batch(1)
    s.save_judgment(rec("e1"))
    assert s.pending_count() == 0 and s.get_judgment("generic", "e1") == rec("e1")
    assert s.raw_of("generic", "e1") is None and s.get_judgment("generic", "nope") is None
    s.save_judgment(rec("x9"))  # saved even without an events row
    assert s.get_judgment("generic", "x9").verdict == "fp"


def test_claim_newest_first_and_claim_stale(tmp_path):
    s = Store(tmp_path / "s.db")
    for i in (2, 0, 1):
        s.enqueue("generic", f"e{i}", "1", {"id": f"e{i}"}, T0 + timedelta(seconds=i))
    assert [q.event_id for q in s.claim_stale(T0 + timedelta(seconds=1), 10)] == ["e0"]
    assert [q.event_id for q in s.claim_batch(5, newest_first=True)] == ["e2", "e1"]


def test_release_returns_rows_to_pending(tmp_path):
    s = Store(tmp_path / "s.db")
    s.enqueue("generic", "e1", "1", {"id": "e1"}, T0)
    b = s.claim_batch(1)
    s.release([b[0].row_id])
    assert [q.event_id for q in s.claim_batch(1)] == ["e1"]


def test_cleared_raw_is_not_left_in_db_file(tmp_path):
    s = Store(tmp_path / "s.db")
    marker = "SECRET-RAW-MARKER-" * 50
    for i in range(20):
        s.enqueue("generic", f"e{i}", "1", {"id": f"e{i}", "x": marker}, T0)
    s.claim_batch(20)
    for i in range(20):
        s.save_judgment(rec(f"e{i}"))
    s.close()
    data = b"".join(f.read_bytes() for f in tmp_path.iterdir() if f.name.startswith("s.db"))
    assert b"SECRET-RAW-MARKER" not in data


def test_feedback_label(tmp_path):
    s = Store(tmp_path / "s.db")
    s.upsert_feedback("generic", "e1", "fp", None, T0)
    assert s.feedback_label("generic", "e1") == "fp" and s.feedback_label("generic", "e2") is None


def test_judgments_since(tmp_path):
    s = Store(tmp_path / "s.db")
    t0 = datetime(2026, 11, 18, 1, 0, tzinfo=timezone.utc)
    for i, dt in enumerate((t0, t0 + timedelta(seconds=1, microseconds=500), t0 + timedelta(minutes=10))):
        s.save_judgment(JudgmentRecord("wazuh", f"e{i}", "31103", "fp", 0.9, "none", 0, "observe", {}, "m", 1.0, dt))
    assert [r.event_id for r in s.judgments_since(t0 + timedelta(seconds=1))] == ["e1", "e2"]
