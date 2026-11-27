from datetime import datetime, timezone

import pytest

from siem_with_llm.feedback import AmbiguousEventId, ImportSummary, import_feedback_csv, record_feedback
from siem_with_llm.modes import PromotionConfig, RuleModes
from siem_with_llm.store import JudgmentRecord, Store

T0 = datetime(2026, 11, 18, tzinfo=timezone.utc)


def setup(tmp_path):
    s = Store(tmp_path / "s.db")
    return s, RuleModes(s, PromotionConfig(min_samples=1))


def judged(s, eid, verdict, rule="1"):
    s.save_judgment(JudgmentRecord("generic", eid, rule, verdict, 0.99, "auto_close", 0, "auto_close", {}, "fake", 1.0, T0))


def test_missed_feedback_demotes(tmp_path):
    s, m = setup(tmp_path)
    m.set_mode("generic", "1", "auto_close", "analyst1", T0, force=True, reason="test")
    judged(s, "e1", "fp")
    r = record_feedback(s, m, "generic", "e1", "tp_failed", "analyst1", T0)
    assert (r.matched, r.missed_tp, r.demoted) == (True, True, True) and m.mode_for("generic", "1") == "observe"


def test_feedback_before_judgment_is_linked_later(tmp_path):
    s, m = setup(tmp_path)
    r = record_feedback(s, m, "generic", "e2", "fp", None, T0)
    assert (r.matched, r.missed_tp, r.demoted) == (False, False, False)
    judged(s, "e2", "fp")
    assert m.stats("generic", "1").n_labeled == 1


def test_bad_label_raises(tmp_path):
    s, m = setup(tmp_path)
    with pytest.raises(ValueError, match="label"):
        record_feedback(s, m, "generic", "e1", "tp", None, T0)


def test_csv_import_is_atomic(tmp_path):
    s, m = setup(tmp_path)
    judged(s, "e1", "fp")
    bad = tmp_path / "bad.csv"
    bad.write_text("source,event_id,label,analyst\ngeneric,e1,fp,a\ngeneric,e2,maybe,a\n", encoding="utf-8")
    with pytest.raises(ValueError, match="line 3"):
        import_feedback_csv(bad, s, m, T0)
    assert s.feedback_count() == 0
    good = tmp_path / "good.csv"
    good.write_text("﻿event_id,label\ne1,fp\ne3,tp_success\n", encoding="utf-8")
    assert import_feedback_csv(good, s, m, T0, default_source="generic") == ImportSummary(n=2, matched=1, missed_tp=0, demoted=0)
    with pytest.raises(ValueError, match="source"):
        import_feedback_csv(good, s, m, T0)


def test_bare_id_finds_the_one_scoped_judgment(tmp_path):
    s, m = setup(tmp_path)
    judged(s, "1794.5@node-1", "fp")
    r = record_feedback(s, m, "generic", "1794.5", "fp", None, T0)
    assert r.matched and s.feedback_label("generic", "1794.5@node-1") == "fp"
    assert s.feedback_label("generic", "1794.5") is None


def test_bare_id_of_two_managers_is_refused(tmp_path):
    s, m = setup(tmp_path)
    judged(s, "1794.5@node-1", "fp")
    judged(s, "1794.5@node-2", "fp")
    with pytest.raises(AmbiguousEventId, match="1794.5@node-1, 1794.5@node-2"):
        record_feedback(s, m, "generic", "1794.5", "fp", None, T0)
    assert s.feedback_count() == 0
    assert record_feedback(s, m, "generic", "1794.5@node-2", "fp", None, T0).matched


def test_csv_with_an_ambiguous_id_saves_nothing(tmp_path):
    s, m = setup(tmp_path)
    judged(s, "e9", "fp")
    judged(s, "1794.5@node-1", "fp")
    judged(s, "1794.5@node-2", "fp")
    p = tmp_path / "fb.csv"
    p.write_text("event_id,label\ne9,fp\n1794.5,fp\n", encoding="utf-8")
    with pytest.raises(ValueError, match="line 3"):
        import_feedback_csv(p, s, m, T0, default_source="generic")
    assert s.feedback_count() == 0
