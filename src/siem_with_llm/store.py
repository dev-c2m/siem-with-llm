"""Service state in SQLite: ingest queue, judgments, feedback, per-rule modes, audit log.

The raw event is deleted once its judgment is saved, so real logs are not kept around.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .enrich import MAX_PER_SOURCE

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    row_id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    event_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    raw TEXT,
    received_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'processing', 'done')),
    src_ip TEXT,
    alert_ts TEXT,
    level INTEGER,
    UNIQUE (source, event_id)
);
CREATE INDEX IF NOT EXISTS events_status ON events (status, received_at, row_id);
CREATE TABLE IF NOT EXISTS judgments (
    source TEXT NOT NULL,
    event_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    confidence REAL NOT NULL,
    ai_action TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    mode TEXT NOT NULL,
    probs TEXT NOT NULL,
    model TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    judged_at TEXT NOT NULL,
    alert_time TEXT,
    judge_version TEXT,
    policy_rule TEXT,
    reason TEXT,
    PRIMARY KEY (source, event_id)
);
CREATE INDEX IF NOT EXISTS judgments_rule ON judgments (source, rule_id);
CREATE TABLE IF NOT EXISTS rule_modes (
    source TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (source, rule_id)
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    source TEXT,
    rule_id TEXT,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY,
    sink TEXT NOT NULL,
    record TEXT NOT NULL,
    added_at REAL NOT NULL,
    kind TEXT NOT NULL DEFAULT 'judgment'
);
CREATE INDEX IF NOT EXISTS outbox_sink ON outbox (sink, id);
CREATE TABLE IF NOT EXISTS feedback (
    source TEXT NOT NULL,
    event_id TEXT NOT NULL,
    label TEXT NOT NULL,
    analyst TEXT,
    received_at TEXT NOT NULL,
    PRIMARY KEY (source, event_id)
);
"""


# Indexes on columns added by a migration: created after it, since an old table lacks them before.
_LATE_INDEXES = """
CREATE INDEX IF NOT EXISTS events_src ON events (src_ip, alert_ts);
CREATE INDEX IF NOT EXISTS events_src_done ON events (received_at) WHERE status = 'done' AND src_ip IS NOT NULL;
CREATE INDEX IF NOT EXISTS outbox_kind ON outbox (sink, kind, id);
"""

SCHEMA_VERSION = 6  # PRAGMA user_version; 0 is a database from before versions existed
PRUNE_CHUNK = 10000  # rows per transaction, so ingest is never blocked for long
_LEVEL_MIN, _LEVEL_MAX = -(2**31), 2**31 - 1  # a rule level outside this is kept as unknown
_UNKNOWN_LEVEL = _LEVEL_MIN - 1  # sorts below every known level

# Under backlog: higher rule levels first; within a level, each source IP takes turns (its newest alert,
# then every other IP's newest, then its second newest, ...), so one noisy source cannot fill the batch.
# Alerts without an IP each have a turn of their own.
_CLAIM_NEXT = f"""
WITH ranked AS (
    SELECT row_id, level, received_at,
           ROW_NUMBER() OVER (PARTITION BY level, COALESCE(src_ip, 'row:' || row_id)
                              ORDER BY received_at DESC, row_id DESC) AS turn
    FROM events WHERE status = 'pending' AND received_at >= ?
)
SELECT e.row_id, e.source, e.event_id, e.rule_id, e.raw, e.received_at
FROM ranked r JOIN events e ON e.row_id = r.row_id
ORDER BY COALESCE(r.level, {_UNKNOWN_LEVEL}) DESC, r.turn, r.received_at DESC, r.row_id DESC
LIMIT ?
"""


ANY_VERSION = object()  # labeled_pairs: judgments of every judge_version


class SchemaError(Exception):
    """The database was made by a newer version of siem-with-llm."""


def _utc(dt: datetime) -> datetime:
    """A time without a zone is taken as UTC."""
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _ts(dt: datetime) -> str:
    # Fixed width so that string order matches time order in SQL comparisons.
    return dt.isoformat(timespec="microseconds")


@dataclass(frozen=True)
class QueuedEvent:
    row_id: int
    source: str
    event_id: str
    rule_id: str
    raw: dict
    received_at: datetime


@dataclass(frozen=True)
class JudgmentRecord:
    source: str
    event_id: str
    rule_id: str
    verdict: str
    confidence: float
    ai_action: str
    risk_score: int
    mode: str
    probs: dict[str, float | None]
    model: str
    latency_ms: float
    judged_at: datetime
    alert_time: datetime | None = None  # the alert's own time, e.g. to find its daily index
    judge_version: str | None = None  # model, question pack and settings that made it (Judge.version)
    policy_rule: str | None = None  # Decision.policy_rule; None for judgments saved before schema 5
    reason: str | None = None  # Decision.reason


def _judgment(r: sqlite3.Row) -> JudgmentRecord:
    return JudgmentRecord(r["source"], r["event_id"], r["rule_id"], r["verdict"], r["confidence"],
                          r["ai_action"], r["risk_score"], r["mode"], json.loads(r["probs"]), r["model"],
                          r["latency_ms"], datetime.fromisoformat(r["judged_at"]),
                          datetime.fromisoformat(r["alert_time"]) if r["alert_time"] else None,
                          r["judge_version"], r["policy_rule"], r["reason"])


class Store:
    def __init__(self, path: str | Path):
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            version = self._db.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                self._db.close()
                raise SchemaError(f"{path} was made by a newer version of siem-with-llm "
                                  f"(schema {version}, this version reads {SCHEMA_VERSION})")
            self._db.execute("PRAGMA secure_delete=ON")  # deleted raw events are zeroed on disk too
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(_SCHEMA)
            if version < SCHEMA_VERSION:
                self._migrate()
            self._db.executescript(_LATE_INDEXES)

    def _migrate(self) -> None:
        self._db.execute("BEGIN IMMEDIATE")
        try:
            cols = {r["name"] for r in self._db.execute("PRAGMA table_info(judgments)")}
            if "alert_time" not in cols:  # databases from v0.0.x
                self._db.execute("ALTER TABLE judgments ADD COLUMN alert_time TEXT")
            for col in ("judge_version",  # schema 1
                        "policy_rule", "reason"):  # schema 5
                if col not in cols:
                    self._db.execute(f"ALTER TABLE judgments ADD COLUMN {col} TEXT")
            event_cols = {r["name"] for r in self._db.execute("PRAGMA table_info(events)")}
            for col, kind in (("src_ip", "TEXT"), ("alert_ts", "TEXT"),  # schema 2
                              ("level", "INTEGER")):  # schema 3
                if col not in event_cols:
                    self._db.execute(f"ALTER TABLE events ADD COLUMN {col} {kind}")
            if "kind" not in {r["name"] for r in self._db.execute("PRAGMA table_info(outbox)")}:  # schema 6
                self._db.execute("ALTER TABLE outbox ADD COLUMN kind TEXT NOT NULL DEFAULT 'judgment'")
            self._db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _tx(self, fn):
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                out = fn(self._db)
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")
            return out

    def _query(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def enqueue(self, source: str, event_id: str, rule_id: str, raw: dict, received_at: datetime,
                src_ip: str | None = None, alert_ts: datetime | None = None, level: int | None = None) -> bool:
        """Queues an event once. src_ip and the alert's time (received_at if unknown) are kept for
        src_alert_count; src_ip and the rule level also set its place in claim_next."""
        if not isinstance(level, int) or isinstance(level, bool) or not _LEVEL_MIN <= level <= _LEVEL_MAX:
            level = None  # e.g. a generic source sending "level": 1e30
        try:
            when = _ts(_utc(alert_ts or received_at))
        except OverflowError:  # an alert time near year 1 or 9999 cannot be moved to UTC
            when = _ts(_utc(received_at))
        try:
            if src_ip is not None:
                src_ip.encode("utf-8")
        except UnicodeEncodeError:  # a lone surrogate from an attacker value: queue the alert, skip the count
            src_ip = None

        def run(db):
            # A judgment outlives its event when old events are pruned; it still marks the alert as seen.
            if db.execute("SELECT 1 FROM judgments WHERE source = ? AND event_id = ?", (source, event_id)).fetchone():
                return False
            cur = db.execute(
                "INSERT OR IGNORE INTO events (source, event_id, rule_id, raw, received_at, status, src_ip, "
                "alert_ts, level) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?)",
                # ASCII JSON: a lone surrogate in an attacker value cannot break the insert.
                (source, event_id, rule_id, json.dumps(raw), _ts(received_at), src_ip, when, level))
            return cur.rowcount == 1
        return self._tx(run)

    def _claim(self, sql: str, args: tuple) -> list[QueuedEvent]:
        def run(db):
            rows = db.execute(sql, args).fetchall()
            if rows:
                db.executemany("UPDATE events SET status = 'processing' WHERE row_id = ?",
                               [(r["row_id"],) for r in rows])
            return [QueuedEvent(r["row_id"], r["source"], r["event_id"], r["rule_id"],
                                json.loads(r["raw"]) if r["raw"] else {},
                                datetime.fromisoformat(r["received_at"])) for r in rows]
        return self._tx(run)

    def claim_next(self, limit: int, received_after: datetime | None = None) -> list[QueuedEvent]:
        """The pending events to judge next (received at or after received_after), in the order of
        _CLAIM_NEXT."""
        return self._claim(_CLAIM_NEXT, (_ts(received_after) if received_after else "", limit))

    def claim_stale(self, cutoff: datetime, limit: int) -> list[QueuedEvent]:
        """Pending events received before cutoff; they are recorded as unjudged without the LLM."""
        return self._claim("SELECT row_id, source, event_id, rule_id, raw, received_at FROM events "
                           "WHERE status = 'pending' AND received_at < ? ORDER BY received_at, row_id LIMIT ?",
                           (_ts(cutoff), limit))

    def release(self, row_ids: list[int]) -> None:
        if row_ids:
            self._tx(lambda db: db.executemany(
                "UPDATE events SET status = 'pending' WHERE row_id = ? AND status = 'processing'",
                [(i,) for i in row_ids]))

    def reset_processing(self) -> int:
        return self._tx(lambda db: db.execute(
            "UPDATE events SET status = 'pending' WHERE status = 'processing'").rowcount)

    def pending_count(self) -> int:
        return self._query("SELECT COUNT(*) FROM events WHERE status IN ('pending', 'processing')")[0][0]

    def oldest_pending_received_at(self) -> datetime | None:
        """When the event that has waited longest in the queue arrived (None: the queue is empty)."""
        rows = self._query("SELECT MIN(received_at) FROM events WHERE status IN ('pending', 'processing')")
        return datetime.fromisoformat(rows[0][0]) if rows[0][0] else None

    def src_alert_count(self, src_ip: str | None, at: datetime, window_s: int, cap: int = MAX_PER_SOURCE) -> int:
        """Queued events (any status) from src_ip whose alert time is within window_s of `at`, either side.

        Counting the queue rather than judged alerts includes alerts still waiting, alerts too old to
        judge and alerts from before a restart."""
        if not src_ip:
            return 0
        try:
            src_ip.encode("utf-8")
            at = _utc(at)
            window = timedelta(seconds=window_s)
            lo, hi = at - window, at + window
        except (UnicodeEncodeError, OverflowError):  # never stored like this (see enqueue)
            return 0
        return self._query("SELECT COUNT(*) FROM (SELECT 1 FROM events WHERE src_ip = ? "
                           "AND alert_ts BETWEEN ? AND ? LIMIT ?)",
                           (src_ip, _ts(lo), _ts(hi), cap))[0][0]

    def clear_src_before(self, before: datetime, chunk: int = PRUNE_CHUNK) -> int:
        """Forgets the source IP and alert time of finished events received before `before`: they are only
        kept to count a source's alerts, and real log values are not kept longer than needed."""
        sql = ("UPDATE events SET src_ip = NULL, alert_ts = NULL WHERE row_id IN (SELECT row_id FROM events "
               "INDEXED BY events_src_done "
               "WHERE status = 'done' AND src_ip IS NOT NULL AND received_at < ? LIMIT ?)")
        total = 0
        while True:
            n = self._tx(lambda db: db.execute(sql, (_ts(before), chunk)).rowcount)
            total += n
            if n < chunk:
                return total

    def raw_of(self, source: str, event_id: str) -> dict | None:
        rows = self._query("SELECT raw FROM events WHERE source = ? AND event_id = ?", (source, event_id))
        return json.loads(rows[0]["raw"]) if rows and rows[0]["raw"] else None

    def save_judgment(self, rec: JudgmentRecord) -> None:
        def run(db):
            db.execute(
                "INSERT OR REPLACE INTO judgments (source, event_id, rule_id, verdict, confidence, ai_action, "
                "risk_score, mode, probs, model, latency_ms, judged_at, alert_time, judge_version, policy_rule, "
                "reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (rec.source, rec.event_id, rec.rule_id, rec.verdict, rec.confidence, rec.ai_action, rec.risk_score,
                 rec.mode, json.dumps(rec.probs), rec.model, rec.latency_ms, rec.judged_at.isoformat(),
                 rec.alert_time.isoformat() if rec.alert_time else None, rec.judge_version, rec.policy_rule,
                 rec.reason))
            db.execute("UPDATE events SET status = 'done', raw = NULL WHERE source = ? AND event_id = ?",
                       (rec.source, rec.event_id))
        self._tx(run)

    def prune(self, before: datetime, chunk: int = PRUNE_CHUNK) -> dict[str, int]:
        """Deletes finished events received and unlabeled judgments made before `before`.

        Feedback, labeled judgments (promotion statistics), rule modes and the audit log are kept, and so
        are auto-closed fp judgments: a late tp label on one must still find it to demote the rule.
        """
        events = ("DELETE FROM events WHERE row_id IN (SELECT row_id FROM events "
                  "WHERE status = 'done' AND received_at < ? LIMIT ?)", _ts(before))
        judgments = ("DELETE FROM judgments WHERE rowid IN (SELECT rowid FROM judgments WHERE judged_at < ? "
                     "AND NOT (mode = 'auto_close' AND verdict = 'fp') AND NOT EXISTS (SELECT 1 FROM feedback f "
                     "WHERE f.source = judgments.source AND f.event_id = judgments.event_id) LIMIT ?)",
                     before.replace(microsecond=0).isoformat())
        counts = {}
        for name, (sql, cutoff) in (("events", events), ("judgments", judgments)):
            counts[name] = 0
            while True:
                n = self._tx(lambda db: db.execute(sql, (cutoff, chunk)).rowcount)
                counts[name] += n
                if n < chunk:
                    break
        return counts

    def get_judgment(self, source: str, event_id: str) -> JudgmentRecord | None:
        rows = self._query("SELECT * FROM judgments WHERE source = ? AND event_id = ?", (source, event_id))
        return _judgment(rows[0]) if rows else None

    def get_mode(self, source: str, rule_id: str) -> str | None:
        rows = self._query("SELECT mode FROM rule_modes WHERE source = ? AND rule_id = ?", (source, rule_id))
        return rows[0]["mode"] if rows else None

    def set_mode_row(self, source: str, rule_id: str, mode: str, at: datetime) -> None:
        self._tx(lambda db: db.execute(
            "INSERT OR REPLACE INTO rule_modes (source, rule_id, mode, updated_at) VALUES (?, ?, ?, ?)",
            (source, rule_id, mode, at.isoformat())))

    def rules_in_mode(self, mode: str) -> list[tuple[str, str]]:
        rows = self._query("SELECT source, rule_id FROM rule_modes WHERE mode = ? ORDER BY source, rule_id", (mode,))
        return [(r["source"], r["rule_id"]) for r in rows]

    def has_judgments(self) -> bool:
        return bool(self._query("SELECT 1 FROM judgments LIMIT 1"))

    def get_meta(self, key: str) -> str | None:
        rows = self._query("SELECT value FROM meta WHERE key = ?", (key,))
        return rows[0]["value"] if rows else None

    def set_meta(self, key: str, value: str) -> None:
        self._tx(lambda db: db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, value)))

    def list_rules(self) -> list[tuple[str, str]]:
        rows = self._query(
            "SELECT source, rule_id FROM rule_modes UNION SELECT source, rule_id FROM judgments "
            "ORDER BY source, rule_id")
        return [(r["source"], r["rule_id"]) for r in rows]

    def add_audit(self, at: datetime, actor: str, action: str, source: str | None, rule_id: str | None,
                  detail: dict) -> None:
        self._tx(lambda db: db.execute(
            "INSERT INTO audit_log (at, actor, action, source, rule_id, detail) VALUES (?, ?, ?, ?, ?, ?)",
            (at.isoformat(), actor, action, source, rule_id, json.dumps(detail, ensure_ascii=False))))

    def list_audit(self, limit: int = 50, action: str | None = None) -> list[dict]:
        where, args = ("WHERE action = ? ", (action,)) if action is not None else ("", ())
        rows = self._query(
            f"SELECT at, actor, action, source, rule_id, detail FROM audit_log {where}ORDER BY id DESC LIMIT ?",
            (*args, limit))
        return [{"at": datetime.fromisoformat(r["at"]), "actor": r["actor"], "action": r["action"],
                 "source": r["source"], "rule_id": r["rule_id"], "detail": json.loads(r["detail"])} for r in rows]

    def upsert_feedback(self, source: str, event_id: str, label: str, analyst: str | None, at: datetime,
                        outbox: Sequence[tuple[str, dict]] = ()) -> None:
        """Saves the label, and in the same transaction queues each (sink, record) for an indexer output to write."""
        def run(db):
            db.execute("INSERT OR REPLACE INTO feedback (source, event_id, label, analyst, received_at) "
                       "VALUES (?, ?, ?, ?, ?)", (source, event_id, label, analyst, at.isoformat()))
            for sink, record in outbox:
                db.execute("INSERT INTO outbox (sink, record, added_at, kind) VALUES (?, ?, ?, 'feedback')",
                           (sink, json.dumps(record), at.timestamp()))
        self._tx(run)

    def feedback_label(self, source: str, event_id: str) -> str | None:
        rows = self._query("SELECT label FROM feedback WHERE source = ? AND event_id = ?", (source, event_id))
        return rows[0]["label"] if rows else None

    def outbox_add(self, sink: str, record: dict, added_at: float) -> int:
        """Keeps an output record until the sink has written it, across restarts."""
        return self._tx(lambda db: db.execute("INSERT INTO outbox (sink, record, added_at) VALUES (?, ?, ?)",
                                              (sink, json.dumps(record), added_at)).lastrowid)

    def outbox_load(self, sink: str, limit: int, kind: str | None = None) -> list[tuple[int, dict, float, str]]:
        """(id, record, added_at, kind) in the order they were added; only one kind if given."""
        if kind is None:
            rows = self._query("SELECT id, record, added_at, kind FROM outbox WHERE sink = ? ORDER BY id LIMIT ?",
                               (sink, limit))
        else:
            rows = self._query("SELECT id, record, added_at, kind FROM outbox WHERE sink = ? AND kind = ? "
                               "ORDER BY id LIMIT ?", (sink, kind, limit))
        return [(r["id"], json.loads(r["record"]), r["added_at"], r["kind"]) for r in rows]

    def outbox_delete(self, ids: list[int]) -> None:
        if ids:
            self._tx(lambda db: db.executemany("DELETE FROM outbox WHERE id = ?", [(i,) for i in ids]))

    def outbox_count(self, sink: str) -> int:
        return self._query("SELECT COUNT(*) FROM outbox WHERE sink = ?", (sink,))[0][0]

    def scoped_event_ids(self, source: str, bare_id: str) -> list[str]:
        """Judged event ids of the form <bare_id>@<scope> (a range on the primary key, not a scan)."""
        rows = self._query("SELECT event_id FROM judgments WHERE source = ? AND event_id >= ? AND event_id < ? "
                           "ORDER BY event_id", (source, bare_id + "@", bare_id + "A"))  # "A" follows "@"
        return [r["event_id"] for r in rows]

    def scoped_feedback_labels(self, source: str, bare_id: str, sep: str) -> list[str]:
        """Labels of "<bare_id><sep>..." event ids, e.g. a label given under the bare id and moved there."""
        prefix = f"{bare_id}{sep}"
        rows = self._query("SELECT label FROM feedback WHERE source = ? AND substr(event_id, 1, ?) = ?",
                           (source, len(prefix), prefix))
        return [r["label"] for r in rows]

    def rekey_feedback(self, source: str, old_id: str, new_id: str) -> None:
        self._tx(lambda db: db.execute("UPDATE OR IGNORE feedback SET event_id = ? WHERE source = ? AND event_id = ?",
                                       (new_id, source, old_id)))

    def feedback_count(self) -> int:
        return self._query("SELECT COUNT(*) FROM feedback")[0][0]

    def latest_judge_version(self, source: str, rule_id: str) -> str | None:
        """judge_version of the rule's most recently saved judgment (None: none yet, or from before versions)."""
        rows = self._query("SELECT judge_version FROM judgments WHERE source = ? AND rule_id = ? "
                           "ORDER BY rowid DESC LIMIT 1", (source, rule_id))
        return rows[0]["judge_version"] if rows else None

    def labeled_pairs(self, source: str, rule_id: str, *,
                      judge_version: object = ANY_VERSION) -> list[tuple[str, str]]:
        """(verdict, label) pairs; only those of one judge_version if given (None: from before versions)."""
        sql = ("SELECT j.verdict, f.label FROM judgments j JOIN feedback f "
               "ON j.source = f.source AND j.event_id = f.event_id WHERE j.source = ? AND j.rule_id = ?")
        args: tuple = (source, rule_id)
        if judge_version is not ANY_VERSION:
            sql += " AND j.judge_version IS ?"
            args += (judge_version,)
        rows = self._query(sql + " ORDER BY j.event_id", args)
        return [(r["verdict"], r["label"]) for r in rows]
