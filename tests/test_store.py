import dataclasses
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from siem_with_llm.store import SCHEMA_VERSION, JudgmentRecord, SchemaError, Store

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


def test_claim_next_is_exclusive(tmp_path):
    s = Store(tmp_path / "s.db")
    for i in (2, 0, 1):
        s.enqueue("generic", f"e{i}", "1", {"id": f"e{i}"}, T0 + timedelta(seconds=i))
    b = s.claim_next(2)
    assert [q.event_id for q in b] == ["e2", "e1"] and b[0].raw == {"id": "e2"}
    assert b[0].received_at == T0 + timedelta(seconds=2)
    assert [q.event_id for q in s.claim_next(5)] == ["e0"] and s.claim_next(5) == []
    assert s.pending_count() == 3
    s.release([b[0].row_id])
    assert [q.event_id for q in s.claim_next(5)] == ["e2"]


def put(s, eid, sec, ip=None, level=None):
    s.enqueue("generic", eid, "1", {"id": eid}, T0 + timedelta(seconds=sec), src_ip=ip, level=level)


def test_claim_next_puts_higher_level_first(tmp_path):
    s = Store(tmp_path / "s.db")
    put(s, "low-new", 5, "203.0.113.10", 6)
    put(s, "high-old", 0, "198.51.100.1", 12)
    assert [q.event_id for q in s.claim_next(2)] == ["high-old", "low-new"]


def test_claim_next_takes_turns_between_source_ips(tmp_path):
    s = Store(tmp_path / "s.db")
    for i in range(5):
        put(s, f"s{i}", i, "203.0.113.10", 6)
    put(s, "o1", 1, "198.51.100.1", 6)
    put(s, "o2", 2, "198.51.100.2", 6)
    # the first turn of every IP, newest first; then the scanner's second turn
    assert [q.event_id for q in s.claim_next(4)] == ["s4", "o2", "o1", "s3"]


def test_claim_next_unknown_level_last_and_no_ip_alone(tmp_path):
    s = Store(tmp_path / "s.db")
    put(s, "n1", 1)
    put(s, "n2", 2)
    put(s, "lv0", 0, "198.51.100.1", 0)
    put(s, "neg", 0, "198.51.100.2", -5)
    # alerts without an IP do not share one turn; an unknown level is below every known one
    assert [q.event_id for q in s.claim_next(4)] == ["lv0", "neg", "n2", "n1"]


def test_claim_next_skips_events_older_than_received_after(tmp_path):
    s = Store(tmp_path / "s.db")
    put(s, "old", 0, "198.51.100.1", 15)
    put(s, "new", 10, "198.51.100.1", 3)
    assert [q.event_id for q in s.claim_next(5, received_after=T0 + timedelta(seconds=5))] == ["new"]
    assert [q.event_id for q in s.claim_stale(T0 + timedelta(seconds=5), 5)] == ["old"]


@pytest.mark.parametrize("level", [10**30, -(2**40), 2**31, -(2**31) - 1])
def test_out_of_range_level_is_stored_as_unknown(tmp_path, level):
    s = Store(tmp_path / "s.db")
    put(s, "big", 1, "198.51.100.1", level)
    put(s, "zero", 0, "198.51.100.2", 0)
    assert [q.event_id for q in s.claim_next(2)] == ["zero", "big"]
    s.close()
    con = sqlite3.connect(tmp_path / "s.db")
    assert con.execute("SELECT level FROM events WHERE event_id = 'big'").fetchone() == (None,)
    con.close()


def test_level_at_the_edges_is_kept(tmp_path):
    s = Store(tmp_path / "s.db")
    put(s, "min", 0, "198.51.100.1", -(2**31))
    put(s, "max", 0, "198.51.100.2", 2**31 - 1)
    put(s, "none", 1, "198.51.100.3")
    assert [q.event_id for q in s.claim_next(3)] == ["max", "min", "none"]


def test_reset_processing_after_crash(tmp_path):
    p = tmp_path / "s.db"
    s = Store(p)
    s.enqueue("generic", "e1", "1", {"id": "e1"}, T0)
    s.claim_next(1)
    s.close()
    s2 = Store(p)
    assert s2.reset_processing() == 1 and [q.event_id for q in s2.claim_next(1)] == ["e1"]


def test_save_judgment_marks_done_and_clears_raw(tmp_path):
    s = Store(tmp_path / "s.db")
    s.enqueue("generic", "e1", "1", {"id": "e1"}, T0)
    s.claim_next(1)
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
    assert [q.event_id for q in s.claim_next(5)] == ["e2", "e1"]


def test_release_returns_rows_to_pending(tmp_path):
    s = Store(tmp_path / "s.db")
    s.enqueue("generic", "e1", "1", {"id": "e1"}, T0)
    b = s.claim_next(1)
    s.release([b[0].row_id])
    assert [q.event_id for q in s.claim_next(1)] == ["e1"]


def test_cleared_raw_is_not_left_in_db_file(tmp_path):
    s = Store(tmp_path / "s.db")
    marker = "SECRET-RAW-MARKER-" * 50
    for i in range(20):
        s.enqueue("generic", f"e{i}", "1", {"id": f"e{i}", "x": marker}, T0)
    s.claim_next(20)
    for i in range(20):
        s.save_judgment(rec(f"e{i}"))
    s.close()
    data = b"".join(f.read_bytes() for f in tmp_path.iterdir() if f.name.startswith("s.db"))
    assert b"SECRET-RAW-MARKER" not in data


def test_feedback_label(tmp_path):
    s = Store(tmp_path / "s.db")
    s.upsert_feedback("generic", "e1", "fp", None, T0)
    assert s.feedback_label("generic", "e1") == "fp" and s.feedback_label("generic", "e2") is None


# The schema of databases made before schema versions existed (v0.0.x).
V0_SCHEMA = """
CREATE TABLE events (row_id INTEGER PRIMARY KEY, source TEXT NOT NULL, event_id TEXT NOT NULL,
    rule_id TEXT NOT NULL, raw TEXT, received_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'processing', 'done')), UNIQUE (source, event_id));
CREATE INDEX events_status ON events (status, received_at, row_id);
CREATE TABLE judgments (source TEXT NOT NULL, event_id TEXT NOT NULL, rule_id TEXT NOT NULL,
    verdict TEXT NOT NULL, confidence REAL NOT NULL, ai_action TEXT NOT NULL, risk_score INTEGER NOT NULL,
    mode TEXT NOT NULL, probs TEXT NOT NULL, model TEXT NOT NULL, latency_ms REAL NOT NULL,
    judged_at TEXT NOT NULL, PRIMARY KEY (source, event_id));
CREATE INDEX judgments_rule ON judgments (source, rule_id);
CREATE TABLE rule_modes (source TEXT NOT NULL, rule_id TEXT NOT NULL, mode TEXT NOT NULL,
    updated_at TEXT NOT NULL, PRIMARY KEY (source, rule_id));
CREATE TABLE audit_log (id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
    source TEXT, rule_id TEXT, detail TEXT NOT NULL);
CREATE TABLE feedback (source TEXT NOT NULL, event_id TEXT NOT NULL, label TEXT NOT NULL, analyst TEXT,
    received_at TEXT NOT NULL, PRIMARY KEY (source, event_id));
"""


def _user_version(path) -> int:
    con = sqlite3.connect(path)
    try:
        return con.execute("PRAGMA user_version").fetchone()[0]
    finally:
        con.close()


def test_new_db_gets_schema_version(tmp_path):
    Store(tmp_path / "s.db").close()
    assert _user_version(tmp_path / "s.db") == SCHEMA_VERSION == 6


def test_unversioned_db_is_adopted(tmp_path):
    db = tmp_path / "s.db"
    con = sqlite3.connect(db)
    con.executescript(V0_SCHEMA)
    con.execute("INSERT INTO judgments VALUES ('generic','e1','1','fp',0.9,'none',10,'observe','{}','m',1.0,"
                "'2026-11-18T00:00:00+00:00')")
    con.commit()
    con.close()
    s = Store(db)
    assert s.get_judgment("generic", "e1").alert_time is None
    s.save_judgment(dataclasses.replace(rec("e2"), alert_time=T0))
    assert s.get_judgment("generic", "e2").alert_time == T0
    s.close()
    assert _user_version(db) == SCHEMA_VERSION
    Store(db).close()  # opening again is a no-op


def test_newer_schema_is_refused(tmp_path):
    db = tmp_path / "s.db"
    Store(db).close()
    con = sqlite3.connect(db)
    con.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    con.commit()
    con.close()
    with pytest.raises(SchemaError, match="newer version of siem-with-llm"):
        Store(db)


def test_alert_time_round_trips(tmp_path):
    s = Store(tmp_path / "s.db")
    t = datetime(2026, 11, 17, 23, 59, tzinfo=timezone(timedelta(hours=9)))
    s.save_judgment(dataclasses.replace(rec("e1"), alert_time=t))
    assert s.get_judgment("generic", "e1").alert_time == t


def test_prune_keeps_labeled_judgments_and_audit(tmp_path):
    s = Store(tmp_path / "s.db")
    old, new = T0 - timedelta(days=40), T0
    for eid, at in (("e1", old), ("e2", old), ("e4", new)):
        s.enqueue("generic", eid, "1", {"id": eid}, at)
        s.claim_next(1)
        s.save_judgment(dataclasses.replace(rec(eid), judged_at=at))
    s.enqueue("generic", "e3", "1", {"id": "e3"}, old)  # still pending
    s.upsert_feedback("generic", "e2", "fp", "analyst", old)
    s.add_audit(old, "someone", "set_mode", "generic", "1", {"to": "prioritize"})

    counts = s.prune(T0 - timedelta(days=30))

    assert counts == {"events": 2, "judgments": 1}
    assert s.get_judgment("generic", "e1") is None and s.get_judgment("generic", "e2") is not None
    assert s.get_judgment("generic", "e4") is not None
    assert s.pending_count() == 1 and s.list_audit() and s.feedback_label("generic", "e2") == "fp"
    assert s.prune(T0 - timedelta(days=30)) == {"events": 0, "judgments": 0}


def test_prune_keeps_auto_closed_fp_judgments(tmp_path):
    # an analyst may label an auto-closed alert weeks later; a tp label must still demote the rule
    s = Store(tmp_path / "s.db")
    old = T0 - timedelta(days=40)
    for eid, mode, verdict in (("closed", "auto_close", "fp"), ("seen", "prioritize", "fp"),
                               ("tp", "auto_close", "tp_failed")):
        s.enqueue("generic", eid, "1", {"id": eid}, old)
        s.claim_next(1)
        s.save_judgment(dataclasses.replace(rec(eid), judged_at=old, mode=mode, verdict=verdict))
    assert s.prune(T0 - timedelta(days=30))["judgments"] == 2
    assert s.get_judgment("generic", "closed") is not None


def test_prune_deletes_in_short_transactions(tmp_path):
    # a long first prune must not hold the store lock that ingest needs
    s = Store(tmp_path / "s.db")
    old = T0 - timedelta(days=40)
    for i in range(5):
        s.enqueue("generic", f"e{i}", "1", {"id": i}, old)
        s.claim_next(1)
        s.save_judgment(dataclasses.replace(rec(f"e{i}"), judged_at=old))
    calls = []
    real = s._tx
    s._tx = lambda fn: calls.append(1) or real(fn)
    assert s.prune(T0 - timedelta(days=30), chunk=2) == {"events": 5, "judgments": 5}
    assert len(calls) >= 6


def test_judged_event_is_not_queued_again_after_its_event_is_pruned(tmp_path):
    s = Store(tmp_path / "s.db")
    old = T0 - timedelta(days=40)
    s.enqueue("generic", "e1", "1", {"id": "e1"}, old)
    s.claim_next(1)
    s.save_judgment(dataclasses.replace(rec("e1", verdict="fp"), judged_at=old))
    s.upsert_feedback("generic", "e1", "fp", "analyst", old)
    s.prune(T0 - timedelta(days=30))
    assert s.enqueue("generic", "e1", "1", {"id": "e1"}, T0) is False
    assert s.pending_count() == 0


def test_judge_version_round_trips_and_old_rows_have_none(tmp_path):
    s = Store(tmp_path / "s.db")
    s.save_judgment(dataclasses.replace(rec("e1"), judge_version="m|web@3|abc"))
    s.save_judgment(rec("e2"))
    assert s.get_judgment("generic", "e1").judge_version == "m|web@3|abc"
    assert s.get_judgment("generic", "e2").judge_version is None


def test_v1_db_gains_judge_version(tmp_path):
    db = tmp_path / "s.db"
    con = sqlite3.connect(db)
    con.executescript(V0_SCHEMA)
    con.execute("ALTER TABLE judgments ADD COLUMN alert_time TEXT")
    con.execute("INSERT INTO judgments VALUES ('generic','e1','1','fp',0.9,'none',10,'observe','{}','m',1.0,"
                "'2026-11-18T00:00:00+00:00',NULL)")
    con.execute("PRAGMA user_version = 1")
    con.commit()
    con.close()
    s = Store(db)
    assert s.get_judgment("generic", "e1").judge_version is None
    s.close()
    assert _user_version(db) == SCHEMA_VERSION


def test_latest_judge_version_and_pairs_of_one_version(tmp_path):
    s = Store(tmp_path / "s.db")
    assert s.latest_judge_version("generic", "1") is None
    for eid, v in (("e1", "old"), ("e2", "old"), ("e3", "new")):
        s.save_judgment(dataclasses.replace(rec(eid), judge_version=v))
        s.upsert_feedback("generic", eid, "fp", None, T0)
    assert s.latest_judge_version("generic", "1") == "new"
    assert len(s.labeled_pairs("generic", "1")) == 3
    assert len(s.labeled_pairs("generic", "1", judge_version="old")) == 2
    assert len(s.labeled_pairs("generic", "1", judge_version="new")) == 1


def test_meta_and_rules_in_mode(tmp_path):
    s = Store(tmp_path / "s.db")
    assert s.get_meta("judge_config") is None
    s.set_meta("judge_config", "abc")
    s.set_meta("judge_config", "def")
    assert s.get_meta("judge_config") == "def"
    s.set_mode_row("generic", "1", "auto_close", T0)
    s.set_mode_row("generic", "2", "observe", T0)
    assert s.rules_in_mode("auto_close") == [("generic", "1")]
    assert s.has_judgments() is False
    s.save_judgment(rec("e1"))
    assert s.has_judgments() is True


T = datetime(2026, 11, 28, 3, 0, tzinfo=timezone.utc)


def test_src_count_counts_both_sides_of_the_window(tmp_path):
    s = Store(tmp_path / "s.db")
    for i, dt in enumerate((-400, -200, 0, 250, 301)):
        s.enqueue("wazuh", f"e{i}", "1", {}, T, src_ip="203.0.113.5", alert_ts=T + timedelta(seconds=dt))
    s.enqueue("wazuh", "other", "1", {}, T, src_ip="203.0.113.6", alert_ts=T)
    assert s.src_alert_count("203.0.113.5", T, 300) == 3
    assert s.src_alert_count(None, T, 300) == 0


def test_src_count_compares_times_across_offsets(tmp_path):
    s = Store(tmp_path / "s.db")
    kst = timezone(timedelta(hours=9))
    s.enqueue("wazuh", "a", "1", {}, T, src_ip="203.0.113.5", alert_ts=T.astimezone(kst))
    s.enqueue("wazuh", "b", "1", {}, T, src_ip="203.0.113.5", alert_ts=T + timedelta(seconds=10))
    assert s.src_alert_count("203.0.113.5", T.astimezone(kst), 60) == 2


def test_src_count_ignores_resent_duplicates(tmp_path):
    s = Store(tmp_path / "s.db")
    for _ in range(3):
        s.enqueue("wazuh", "same", "1", {}, T, src_ip="203.0.113.5", alert_ts=T)
    assert s.src_alert_count("203.0.113.5", T, 300) == 1


def test_src_count_stops_at_cap(tmp_path):
    s = Store(tmp_path / "s.db")
    for i in range(5):
        s.enqueue("wazuh", f"e{i}", "1", {}, T, src_ip="203.0.113.5", alert_ts=T)
    assert s.src_alert_count("203.0.113.5", T, 300, cap=3) == 3


def test_src_count_uses_received_time_when_the_alert_has_none(tmp_path):
    s = Store(tmp_path / "s.db")
    s.enqueue("wazuh", "a", "1", {}, T, src_ip="203.0.113.5")
    assert s.src_alert_count("203.0.113.5", T + timedelta(seconds=30), 60) == 1


def test_v2_db_gains_src_columns(tmp_path):
    db = tmp_path / "s.db"
    con = sqlite3.connect(db)
    con.executescript(V0_SCHEMA)
    con.execute("ALTER TABLE judgments ADD COLUMN alert_time TEXT")
    con.execute("ALTER TABLE judgments ADD COLUMN judge_version TEXT")
    con.execute("INSERT INTO events (source, event_id, rule_id, raw, received_at, status) "
                "VALUES ('wazuh', 'old', '1', '{}', ?, 'pending')", (T.isoformat(timespec="microseconds"),))
    con.execute("PRAGMA user_version = 2")
    con.commit()
    con.close()
    s = Store(db)
    assert _user_version(db) == SCHEMA_VERSION == 6
    assert s.claim_next(10)[0].event_id == "old"
    assert s.src_alert_count("203.0.113.5", T, 300) == 0
    s.enqueue("wazuh", "new", "1", {}, T, src_ip="203.0.113.5", alert_ts=T)
    assert s.src_alert_count("203.0.113.5", T, 300) == 1


def test_schema_3_database_gets_level_and_keeps_pending(tmp_path):
    db = tmp_path / "s.db"
    con = sqlite3.connect(db)
    con.executescript(V0_SCHEMA)
    con.execute("ALTER TABLE judgments ADD COLUMN alert_time TEXT")
    con.execute("ALTER TABLE judgments ADD COLUMN judge_version TEXT")
    con.execute("ALTER TABLE events ADD COLUMN src_ip TEXT")
    con.execute("ALTER TABLE events ADD COLUMN alert_ts TEXT")
    for eid, sec in (("a", 0), ("b", 1)):
        at = (T + timedelta(seconds=sec)).isoformat(timespec="microseconds")
        con.execute("INSERT INTO events (source, event_id, rule_id, raw, received_at, status, src_ip, alert_ts) "
                    "VALUES ('wazuh', ?, '1', '{}', ?, 'pending', '203.0.113.5', ?)", (eid, at, at))
    con.execute("PRAGMA user_version = 3")
    con.commit()
    con.close()
    s = Store(db)
    assert _user_version(db) == SCHEMA_VERSION == 6
    s.enqueue("wazuh", "c", "1", {}, T, src_ip="198.51.100.1", level=3)
    assert [q.event_id for q in s.claim_next(5)] == ["c", "b", "a"]


def test_reason_round_trips_and_old_rows_have_none(tmp_path):
    s = Store(tmp_path / "s.db")
    s.save_judgment(dataclasses.replace(rec("e1"), policy_rule="not_attack", reason="attack 0.10 < 0.50 -> fp"))
    s.save_judgment(rec("e2"))
    got = s.get_judgment("generic", "e1")
    assert (got.policy_rule, got.reason) == ("not_attack", "attack 0.10 < 0.50 -> fp")
    old = s.get_judgment("generic", "e2")
    assert old.policy_rule is None and old.reason is None


def test_schema_4_database_gains_reason_columns(tmp_path):
    db = tmp_path / "s.db"
    con = sqlite3.connect(db)
    con.executescript(V0_SCHEMA)
    for col in ("alert_time", "judge_version"):
        con.execute(f"ALTER TABLE judgments ADD COLUMN {col} TEXT")
    for col, kind in (("src_ip", "TEXT"), ("alert_ts", "TEXT"), ("level", "INTEGER")):
        con.execute(f"ALTER TABLE events ADD COLUMN {col} {kind}")
    con.execute("INSERT INTO judgments VALUES ('generic','e1','1','fp',0.9,'none',10,'observe','{}','m',1.0,"
                "'2026-11-18T00:00:00+00:00',NULL,'v1')")
    con.execute("PRAGMA user_version = 4")
    con.commit()
    con.close()
    s = Store(db)
    assert _user_version(db) == SCHEMA_VERSION == 6
    old = s.get_judgment("generic", "e1")
    assert (old.verdict, old.judge_version, old.policy_rule, old.reason) == ("fp", "v1", None, None)
    s.save_judgment(dataclasses.replace(rec("e2"), policy_rule="attack_blocked", reason="x -> tp_failed"))
    assert s.get_judgment("generic", "e2").reason == "x -> tp_failed"
    s.close()
    Store(db).close()  # opening again is a no-op


def test_unencodable_src_ip_is_not_kept(tmp_path):
    s = Store(tmp_path / "s.db")
    assert s.enqueue("wazuh", "a", "1", {}, T, src_ip="203.0.113.5\ud800", alert_ts=T) is True
    assert s.claim_next(1)[0].event_id == "a"


def test_schema_5_database_gains_outbox_kind(tmp_path):
    db = tmp_path / "s.db"
    con = sqlite3.connect(db)
    con.executescript(V0_SCHEMA)
    for col in ("alert_time", "judge_version", "policy_rule", "reason"):
        con.execute(f"ALTER TABLE judgments ADD COLUMN {col} TEXT")
    for col, kind in (("src_ip", "TEXT"), ("alert_ts", "TEXT"), ("level", "INTEGER")):
        con.execute(f"ALTER TABLE events ADD COLUMN {col} {kind}")
    con.execute("CREATE TABLE outbox (id INTEGER PRIMARY KEY, sink TEXT NOT NULL, record TEXT NOT NULL, "
                "added_at REAL NOT NULL)")
    con.execute("INSERT INTO outbox (sink, record, added_at) VALUES ('ix', '{\"event_id\": \"e1\"}', 1.0)")
    con.execute("PRAGMA user_version = 5")
    con.commit()
    con.close()
    s = Store(db)
    assert _user_version(db) == SCHEMA_VERSION == 6
    assert s.outbox_load("ix", 10) == [(1, {"event_id": "e1"}, 1.0, "judgment")]  # queued before kinds existed
    s.close()
    Store(db).close()  # opening again is a no-op


def test_outbox_kinds_load_apart(tmp_path):
    s = Store(tmp_path / "s.db")
    s.outbox_add("ix", {"event_id": "e1"}, 1.0)
    s.upsert_feedback("generic", "e1", "fp", None, T0, outbox=[("ix", {"event_id": "e1", "feedback": {}})])
    assert [k for *_, k in s.outbox_load("ix", 10)] == ["judgment", "feedback"]
    assert [r["event_id"] for _, r, _, _ in s.outbox_load("ix", 10, kind="feedback")] == ["e1"]
    assert len(s.outbox_load("ix", 10, kind="judgment")) == 1 and s.outbox_load("other", 10) == []


def test_feedback_and_its_outbox_rows_are_one_transaction(tmp_path):
    s = Store(tmp_path / "s.db")
    s.upsert_feedback("generic", "e1", "fp", None, T0, outbox=[("a", {"x": 1}), ("b", {"x": 2})])
    assert s.feedback_label("generic", "e1") == "fp" and s.outbox_count("a") == s.outbox_count("b") == 1
    with pytest.raises(TypeError):
        s.upsert_feedback("generic", "e2", "fp", None, T0, outbox=[("a", {"x": 3}), ("b", {"bad": object()})])
    assert s.feedback_label("generic", "e2") is None and s.outbox_count("a") == 1
