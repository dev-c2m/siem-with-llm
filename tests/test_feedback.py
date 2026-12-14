import json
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


def write_csv(tmp_path, text, name="fb.csv"):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def test_import_discover_csv_by_feedback_key(tmp_path):
    s, m = setup(tmp_path)
    judged(s, "1794.5@node-1", "fp")
    p = write_csv(tmp_path, '"@timestamp",ai.verdict,ai.feedback_key,rule.description,label\n'
                            '"Dec 14, 2026 @ 10:00:00.000",fp,generic:1794.5@node-1,"SQL, injection",tp_failed\n')
    r = import_feedback_csv(p, s, m, T0, sources=["generic"])
    assert (r.n, r.matched, r.missed_tp) == (1, 1, 1)
    assert s.feedback_label("generic", "1794.5@node-1") == "tp_failed"


def test_import_discover_report_of_all_fields(tmp_path):
    # Reporting -> Generate CSV with no field selected: document metadata, then every field under _source.
    s, m = setup(tmp_path)
    judged(s, "1794.5@node-1", "fp")
    judged(s, "1795.0@node-2", "fp")
    p = write_csv(tmp_path, "_index,_id,_version,_score,_source.manager.name,_source.rule.id,_source.id,"
                            "_source.ai.feedback_key,label\n"
                            "wazuh-alerts-4.x-2026.12.14,doc-1,1,,node-1,31101,1794.5,generic:1794.5@node-1,fp\n"
                            "wazuh-alerts-4.x-2026.12.14,doc-2,1,,node-2,31101,1795.0,,tp_failed\n")
    r = import_feedback_csv(p, s, m, T0, default_source="generic", sources=["generic"])
    assert (r.n, r.matched) == (2, 2)
    assert s.feedback_label("generic", "1794.5@node-1") == "fp"
    assert s.feedback_label("generic", "1795.0@node-2") == "tp_failed"  # _source.id with _source.manager.name


def test_import_discover_report_of_selected_fields(tmp_path):
    # Reporting -> Generate CSV with fields selected: the dots in each field name come escaped.
    s, m = setup(tmp_path)
    judged(s, "1794.5@node-1", "fp")
    judged(s, "1795.0@node-2", "fp")
    p = write_csv(tmp_path, "ai\\.feedback_key,data\\.url,label\ngeneric:1794.5@node-1,/contact.php,fp\n")
    assert import_feedback_csv(p, s, m, T0, sources=["generic"]).matched == 1
    assert s.feedback_label("generic", "1794.5@node-1") == "fp"
    p = write_csv(tmp_path, "id,manager\\.name,label\n1795.0,node-2,fp\n", "ids.csv")
    assert import_feedback_csv(p, s, m, T0, default_source="generic").matched == 1


def test_import_column_named_twice_fails(tmp_path):
    s, m = setup(tmp_path)
    p = write_csv(tmp_path, "ai.feedback_key,_source.ai.feedback_key,label\ngeneric:e1,generic:e2,fp\n")
    with pytest.raises(ValueError, match="line 1: column ai.feedback_key appears more than once"):
        import_feedback_csv(p, s, m, T0, sources=["generic"])
    p = write_csv(tmp_path, "ai.feedback_key,label,,\ngeneric:e1,fp,,\n", "blank.csv")
    assert import_feedback_csv(p, s, m, T0, sources=["generic"]).n == 1  # blank columns Excel leaves are fine


def test_import_feedback_key_without_the_ai_prefix(tmp_path):
    s, m = setup(tmp_path)
    p = write_csv(tmp_path, "feedback_key,label\ngeneric:e1,fp\n")
    assert import_feedback_csv(p, s, m, T0, sources=["generic"]).n == 1
    assert s.feedback_label("generic", "e1") == "fp"


def test_import_feedback_key_takes_the_longest_known_source(tmp_path):
    s, m = setup(tmp_path)
    p = write_csv(tmp_path, "ai.feedback_key,label\nweb:eu:e1,fp\nweb:e2,fp\n")
    import_feedback_csv(p, s, m, T0, sources=["web", "web:eu"])
    assert s.feedback_label("web:eu", "e1") == "fp" and s.feedback_label("web", "e2") == "fp"
    bad = write_csv(tmp_path, "ai.feedback_key,label\nother:e1,fp\n", "bad.csv")
    with pytest.raises(ValueError, match="line 2.*other:e1"):
        import_feedback_csv(bad, s, m, T0, sources=["web"])


def test_import_discover_csv_by_id_and_manager(tmp_path):
    s, m = setup(tmp_path)
    judged(s, "1794.5@node-2", "fp")
    judged(s, "1795.0@node-1", "fp")
    p = write_csv(tmp_path, "id,manager.name,rule.id,label\n1794.5,node-2,31103,fp\n1795.0,-,31103,tp_failed\n")
    r = import_feedback_csv(p, s, m, T0, default_source="generic")
    assert r.n == 2 and r.matched == 2
    assert s.feedback_label("generic", "1794.5@node-2") == "fp"
    assert s.feedback_label("generic", "1795.0@node-1") == "tp_failed"  # the bare id finds its one judgment


def test_import_falls_back_from_an_empty_feedback_key_to_id(tmp_path):
    # Alerts not judged yet have no ai.feedback_key in a Discover export.
    s, m = setup(tmp_path)
    p = write_csv(tmp_path, "ai.feedback_key,id,manager.name,label\n-,e5,node-1,fp\ngeneric:e6,,,fp\n")
    assert import_feedback_csv(p, s, m, T0, default_source="generic", sources=["generic"]).n == 2
    assert s.feedback_label("generic", "e5@node-1") == "fp" and s.feedback_label("generic", "e6") == "fp"


def test_import_without_a_label_column_explains(tmp_path):
    s, m = setup(tmp_path)
    with pytest.raises(ValueError, match="no label column.*found Label"):
        import_feedback_csv(write_csv(tmp_path, "event_id,Label\ne1,fp\n"), s, m, T0, default_source="generic")
    with pytest.raises(ValueError, match="no label column.*found ai.feedback.label"):
        import_feedback_csv(write_csv(tmp_path, "ai.feedback_key,ai.feedback.label\ngeneric:e1,fp\n"), s, m, T0)
    with pytest.raises(ValueError, match="add a column named label"):
        import_feedback_csv(write_csv(tmp_path, "event_id\ne1\n"), s, m, T0, default_source="generic")


def test_import_without_a_column_naming_the_alert_explains(tmp_path):
    s, m = setup(tmp_path)
    with pytest.raises(ValueError, match="line 1.*ai.feedback_key.*event_id.*manager.name"):
        import_feedback_csv(write_csv(tmp_path, "rule.id,label\n31103,fp\n"), s, m, T0, default_source="generic")


def test_import_row_without_an_alert_value_fails(tmp_path):
    s, m = setup(tmp_path)
    p = write_csv(tmp_path, "ai.feedback_key,id,label\ngeneric:e1,,fp\n-,-,fp\n")
    with pytest.raises(ValueError, match="line 3"):
        import_feedback_csv(p, s, m, T0, default_source="generic")
    assert s.feedback_count() == 0


def test_import_skips_rows_without_a_label(tmp_path):
    s, m = setup(tmp_path)
    p = write_csv(tmp_path, "event_id,label\ne1,fp\ne2,\ne3, \n")
    r = import_feedback_csv(p, s, m, T0, default_source="generic")
    assert (r.n, r.skipped) == (1, 2) and s.feedback_count() == 1


def test_import_same_label_twice_is_recorded_once(tmp_path):
    s, m = setup(tmp_path)
    p = write_csv(tmp_path, "event_id,label\ne1,fp\ne1,fp\n")
    r = import_feedback_csv(p, s, m, T0, default_source="generic")
    assert (r.n, r.duplicates) == (1, 1)


def test_import_conflicting_labels_for_one_alert_saves_nothing(tmp_path):
    # Letting the last line win could hide a missed true positive behind a later fp.
    s, m = setup(tmp_path)
    judged(s, "1794.5@node-1", "fp")
    p = write_csv(tmp_path, "event_id,label\ne9,fp\n1794.5@node-1,tp_failed\n1794.5,fp\n")
    with pytest.raises(ValueError, match="line 4.*'fp'.*'tp_failed' on line 3"):
        import_feedback_csv(p, s, m, T0, default_source="generic")
    assert s.feedback_count() == 0


def test_import_counts_ids_that_match_no_judgment(tmp_path):
    # Excel keeps 15 significant digits, so 1793610025.112971 comes back as 1793610025.11297.
    s, m = setup(tmp_path)
    judged(s, "1793610025.112971@node-1", "fp")
    judged(s, "e2", "fp")
    p = write_csv(tmp_path, "id,manager.name,event_id,label\n1793610025.11297,node-1,,fp\n"
                            "1793610025.112971,node-1,,fp\n,,e3,fp\n")
    r = import_feedback_csv(p, s, m, T0, default_source="generic")
    assert (r.n, r.matched, r.unmatched_ids) == (3, 1, 1)  # e3 was named by event_id: not judged yet is normal


def test_import_of_a_csv_not_in_utf8_says_how_to_save_it(tmp_path):
    s, m = setup(tmp_path)
    p = tmp_path / "fb.csv"
    p.write_bytes("event_id,label,analyst\ne1,fp,\xc0\xcc\xb8\xa7\n".encode("latin-1"))
    with pytest.raises(ValueError, match="not UTF-8.*CSV UTF-8"):
        import_feedback_csv(p, s, m, T0, default_source="generic")


def test_import_reads_long_fields_and_reports_broken_rows(tmp_path):
    s, m = setup(tmp_path)
    p = write_csv(tmp_path, f'event_id,full_log,label\ne1,"{"x" * 200_000}",fp\n')
    assert import_feedback_csv(p, s, m, T0, default_source="generic").n == 1
    p = write_csv(tmp_path, f'event_id,full_log,label\ne2,"{"x" * (17 << 20)}",fp\n', name="huge.csv")
    with pytest.raises(ValueError, match="after line 1: not a readable CSV row.*field larger"):
        import_feedback_csv(p, s, m, T0, default_source="generic")


FB_AT = datetime(2026, 11, 18, 1, 2, 3, tzinfo=timezone.utc)


def test_feedback_queues_indexer_writes_without_the_analyst(tmp_path):
    from siem_with_llm.outputs import FeedbackTarget
    s, m = setup(tmp_path)
    s.save_judgment(JudgmentRecord("generic", "e1", "1", "fp", 0.99, "none", 0, "observe", {}, "fake", 1.0, T0,
                                   alert_time=datetime(2026, 11, 17, 15, 30, tzinfo=timezone.utc)))
    targets = [FeedbackTarget("wazuh_indexer:a:9200", None),
               FeedbackTarget("wazuh_indexer:b:9200", frozenset({"other"}))]
    r = record_feedback(s, m, "generic", "e1", "fp", "analyst-name", FB_AT, targets=targets)
    assert r.queued == 1 and s.outbox_count("wazuh_indexer:b:9200") == 0
    [(_, record, _, kind)] = s.outbox_load("wazuh_indexer:a:9200", 10)
    assert kind == "feedback" and record == {
        "event_id": "e1", "source": "generic", "alert_time": "2026-11-17T15:30:00Z",
        "feedback": {"label": "fp", "at": "2026-11-18T01:02:03Z"}}
    assert "analyst-name" not in json.dumps(record)
    # Feedback before the judgment: the alert's day is unknown.
    record_feedback(s, m, "generic", "e2", "tp_failed", None, FB_AT, targets=targets)
    assert s.outbox_load("wazuh_indexer:a:9200", 10)[1][1]["alert_time"] is None


def test_csv_import_queues_indexer_writes(tmp_path):
    from siem_with_llm.outputs import FeedbackTarget
    s, m = setup(tmp_path)
    p = write_csv(tmp_path, "event_id,label\ne1,fp\ne2,\ne3,tp_failed\n")
    r = import_feedback_csv(p, s, m, T0, default_source="generic",
                            targets=[FeedbackTarget("wazuh_indexer:a:9200", None)])
    assert r.queued == 2 and s.outbox_count("wazuh_indexer:a:9200") == 2
