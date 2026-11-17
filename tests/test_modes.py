from datetime import datetime, timezone

import pytest

from siem_with_llm.modes import ModeError, PromotionConfig, RuleModes
from siem_with_llm.store import JudgmentRecord, Store

T0 = datetime(2026, 11, 18, tzinfo=timezone.utc)
SMALL = PromotionConfig(min_samples=10, min_fp_precision=0.99, max_missed_tp=0)


def labeled(store, n, verdict, label, rule="1", start=0):
    for i in range(start, start + n):
        eid = f"{rule}-{verdict}-{label}-{i}"
        store.save_judgment(JudgmentRecord("generic", eid, rule, verdict, 0.9, "none", 0, "observe", {}, "fake", 1.0, T0))
        store.upsert_feedback("generic", eid, label, "analyst1", T0)


def test_default_and_pinned_modes(tmp_path):
    m = RuleModes(Store(tmp_path / "s.db"), SMALL, pinned=frozenset({("generic", "9")}))
    assert m.mode_for("generic", "1") == "observe"
    assert m.set_mode("generic", "1", "prioritize", "analyst1", T0) == "observe"
    assert m.mode_for("generic", "1") == "prioritize"
    with pytest.raises(ModeError, match="pinned"):
        m.set_mode("generic", "9", "prioritize", "analyst1", T0, force=True, reason="x")
    with pytest.raises(ModeError):
        m.set_mode("generic", "1", "bogus", "analyst1", T0)


def test_auto_close_requires_criteria(tmp_path):
    s = Store(tmp_path / "s.db")
    m = RuleModes(s, SMALL)
    labeled(s, 9, "fp", "fp")
    with pytest.raises(ModeError, match="samples 9/10"):
        m.set_mode("generic", "1", "auto_close", "analyst1", T0)
    labeled(s, 1, "fp", "fp", start=9)
    st = m.stats("generic", "1")
    assert st.n_labeled == 10 and st.fp_precision == 1.0 and st.eligible_auto_close and st.reasons == ()
    m.set_mode("generic", "1", "auto_close", "analyst1", T0)
    assert m.mode_for("generic", "1") == "auto_close"


def test_missed_tp_blocks_and_force_needs_reason(tmp_path):
    s = Store(tmp_path / "s.db")
    m = RuleModes(s, SMALL)
    labeled(s, 10, "fp", "fp")
    labeled(s, 1, "fp", "tp_failed")
    st = m.stats("generic", "1")
    assert st.missed_tp == 1 and not st.eligible_auto_close and any("missed true positives" in r for r in st.reasons)
    with pytest.raises(ModeError, match="reason"):
        m.set_mode("generic", "1", "auto_close", "analyst1", T0, force=True)
    m.set_mode("generic", "1", "auto_close", "analyst1", T0, force=True, reason="pilot")
    last = s.list_audit(1)[0]
    assert last["action"] == "set_mode" and last["detail"]["forced"] is True and last["detail"]["reason"] == "pilot"


def test_stats_definitions(tmp_path):
    s = Store(tmp_path / "s.db")
    m = RuleModes(s, SMALL)
    labeled(s, 1, "tp_success_suspect", "tp_success")
    labeled(s, 1, "tp_failed", "tp_success")
    labeled(s, 1, "uncertain", "tp_success")
    labeled(s, 1, "fp", "fp")
    st = m.stats("generic", "1")
    assert st.n_labeled == 4 and st.agreement_3class == 2 / 3 and st.agreement_2class == 1.0
    assert st.fp_precision == 1.0 and st.missed_tp == 1


def test_auto_demote(tmp_path):
    s = Store(tmp_path / "s.db")
    m = RuleModes(s, SMALL)
    m.set_mode("generic", "1", "prioritize", "analyst1", T0)
    assert m.auto_demote("generic", "1", T0, {"event_id": "e1"}) is True
    assert m.mode_for("generic", "1") == "observe" and m.auto_demote("generic", "1", T0, {}) is False
    a = s.list_audit(1)[0]
    assert (a["actor"], a["action"], a["detail"]["from"]) == ("system", "auto_demote", "prioritize")
    assert s.list_rules() == [("generic", "1")]
