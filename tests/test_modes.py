from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from siem_with_llm.cli import main
from siem_with_llm.modes import ModeError, PromotionConfig, RuleModes
from siem_with_llm.store import JudgmentRecord, Store

ROOT = Path(__file__).parents[1]
T0 = datetime(2026, 11, 18, tzinfo=timezone.utc)
# 10 of 10 correct fp judgments has a Wilson lower bound of 0.72, so 0.7 lets ten samples pass.
SMALL = PromotionConfig(min_samples=10, min_fp_precision=0.7, max_missed_tp=0, min_fp_judgments=5)


def labeled(store, n, verdict, label, rule="1", start=0, version=None):
    for i in range(start, start + n):
        eid = f"{rule}-{verdict}-{label}-{i}-{version}"
        store.save_judgment(JudgmentRecord("generic", eid, rule, verdict, 0.9, "none", 0, "observe", {}, "fake",
                                           1.0, T0, judge_version=version))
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


def test_fp_precision_needs_enough_fp_judgments(tmp_path):
    s = Store(tmp_path / "s.db")
    m = RuleModes(s, PromotionConfig(min_samples=10, min_fp_precision=0.5, min_fp_judgments=30))
    labeled(s, 1, "fp", "fp")
    labeled(s, 499, "tp_failed", "tp_failed")
    st = m.stats("generic", "1")
    assert st.fp_precision == 1.0 and st.fp_judged == 1
    assert not st.eligible_auto_close and "fp judgments 1/30" in st.reasons


def test_fp_precision_is_compared_by_its_lower_bound(tmp_path):
    s = Store(tmp_path / "s.db")
    m = RuleModes(s, PromotionConfig(min_samples=1, min_fp_precision=0.9, min_fp_judgments=1))
    labeled(s, 30, "fp", "fp")
    st = m.stats("generic", "1")
    assert st.fp_precision == 1.0 and st.fp_precision_low == pytest.approx(30 / (30 + 1.96 ** 2), abs=1e-3)
    assert not st.eligible_auto_close and any("lower bound 0.886 < 0.900" in r for r in st.reasons)
    labeled(s, 10, "fp", "fp", start=30)
    assert m.stats("generic", "1").eligible_auto_close


def test_min_fp_judgments_must_be_a_whole_number():
    for bad in (0, -1, 2.5, True, "30"):
        with pytest.raises(ValueError, match="min_fp_judgments"):
            PromotionConfig(min_fp_judgments=bad)


def test_stats_count_only_the_newest_judge_version(tmp_path):
    s = Store(tmp_path / "s.db")
    m = RuleModes(s, SMALL)
    labeled(s, 10, "fp", "fp", version="v1")
    assert m.stats("generic", "1").eligible_auto_close
    labeled(s, 1, "fp", "fp", version="v2")
    st = m.stats("generic", "1")
    assert st.n_labeled == 1 and not st.eligible_auto_close and "samples 1/10" in st.reasons


def test_list_audit_filters_by_action(tmp_path):
    s = Store(tmp_path / "s.db")
    s.add_audit(T0, "system", "auto_demote", "generic", "1", {"label": "tp_failed"})
    for i in range(3):
        s.add_audit(T0 + timedelta(minutes=i + 1), "analyst1", "set_mode", "generic", "2", {"to": "prioritize"})
    assert [a["action"] for a in s.list_audit(2)] == ["set_mode", "set_mode"]
    demoted = s.list_audit(2, action="auto_demote")
    assert [(a["action"], a["rule_id"]) for a in demoted] == [("auto_demote", "1")]


def modes_cfg(tmp_path):
    text = ("llm: {base_url: 'http://127.0.0.1:9'}\n"
            f"question_pack: '{(ROOT / 'question_packs' / 'web.yaml').as_posix()}'\n"
            f"sources: {{generic: '{(ROOT / 'mappings' / 'generic.yaml').as_posix()}'}}\n"
            "service: {host: '127.0.0.1', port: 0, db_path: s.db}\n"
            "outputs: [{type: jsonl, path: out/j.jsonl}]\n"
            # two correct fp judgments have a Wilson lower bound of 0.34
            "promotion: {min_samples: 2, min_fp_judgments: 2, min_fp_precision: 0.3}\n"
            "pinned_observe: ['generic:9']\n")
    p = tmp_path / "cfg.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def rule_lines(out):
    return {line.split("  ")[1]: line for line in out.splitlines() if line.startswith("generic  ")}


def test_modes_list_eligible_shows_only_candidates(tmp_path, capsys):
    cfg = modes_cfg(tmp_path)
    s = Store(tmp_path / "s.db")
    labeled(s, 2, "fp", "fp", rule="1")  # meets the criteria, in observe: a candidate
    labeled(s, 2, "fp", "fp", rule="2")  # meets the criteria but already auto_close
    s.set_mode_row("generic", "2", "auto_close", T0)
    labeled(s, 1, "fp", "fp", rule="3")  # too few samples
    labeled(s, 2, "fp", "fp", rule="9")  # meets the criteria but pinned to observe
    s.close()
    assert main(["modes", "list", "--config", str(cfg)]) == 0
    assert set(rule_lines(capsys.readouterr().out)) == {"1", "2", "3", "9"}
    assert main(["modes", "list", "--config", str(cfg), "--eligible"]) == 0
    out = capsys.readouterr().out
    lines = rule_lines(out)
    assert out.startswith("source  rule_id  mode")
    assert set(lines) == {"1"} and "  observe  " in lines["1"] and lines["1"].endswith("yes")


def test_modes_list_eligible_none(tmp_path, capsys):
    cfg = modes_cfg(tmp_path)
    s = Store(tmp_path / "s.db")
    labeled(s, 1, "fp", "fp", rule="3")
    s.close()
    assert main(["modes", "list", "--config", str(cfg), "--eligible"]) == 0
    assert capsys.readouterr().out.strip() == "no rule is ready for auto_close"


def test_modes_history_filters_by_action_before_the_limit(tmp_path, capsys):
    cfg = modes_cfg(tmp_path)
    s = Store(tmp_path / "s.db")
    s.add_audit(T0, "system", "auto_demote", "generic", "1",
                {"event_id": "e7", "verdict": "fp", "label": "tp_failed", "from": "auto_close"})
    for i in range(3):
        s.add_audit(T0 + timedelta(minutes=i + 1), "analyst1", "set_mode", "generic", "2", {"to": "prioritize"})
    s.close()
    assert main(["modes", "history", "--config", str(cfg), "--limit", "2"]) == 0
    assert "auto_demote" not in capsys.readouterr().out
    assert main(["modes", "history", "--config", str(cfg), "--limit", "2", "--action", "auto_demote"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    assert "system  auto_demote  generic:1" in lines[0] and '"label": "tp_failed"' in lines[0]


def test_modes_history_rejects_unknown_action(tmp_path, capsys):
    with pytest.raises(SystemExit) as e:
        main(["modes", "history", "--config", str(modes_cfg(tmp_path)), "--action", "auto_demoted"])
    assert e.value.code == 2 and "invalid choice" in capsys.readouterr().err
