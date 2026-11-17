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
    s.save_judgment(rec("x9"))  # 이벤트 행 없이도 저장
    assert s.get_judgment("generic", "x9").verdict == "fp"
