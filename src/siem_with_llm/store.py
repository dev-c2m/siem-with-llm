"""서비스 상태 저장소 (SQLite): 수신 큐, 판정, 피드백, 룰별 모드, 감사 로그.

원본 이벤트(raw)는 판정이 저장되면 지운다. 실제 로그를 오래 보관하지 않기 위해서다.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    row_id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    event_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    raw TEXT,
    received_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'processing', 'done')),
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
    PRIMARY KEY (source, event_id)
);
CREATE INDEX IF NOT EXISTS judgments_rule ON judgments (source, rule_id);
"""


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


class Store:
    def __init__(self, path: str | Path):
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _tx(self, fn):
        """잠금 + 트랜잭션 안에서 fn(conn) 실행."""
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

    # ---- 큐 ----

    def enqueue(self, source: str, event_id: str, rule_id: str, raw: dict, received_at: datetime) -> bool:
        def run(db):
            cur = db.execute(
                "INSERT OR IGNORE INTO events (source, event_id, rule_id, raw, received_at, status) "
                "VALUES (?, ?, ?, ?, ?, 'pending')",
                (source, event_id, rule_id, json.dumps(raw, ensure_ascii=False), received_at.isoformat()))
            return cur.rowcount == 1
        return self._tx(run)

    def claim_batch(self, limit: int) -> list[QueuedEvent]:
        def run(db):
            rows = db.execute(
                "SELECT row_id, source, event_id, rule_id, raw, received_at FROM events "
                "WHERE status = 'pending' ORDER BY received_at, row_id LIMIT ?", (limit,)).fetchall()
            if rows:
                db.executemany("UPDATE events SET status = 'processing' WHERE row_id = ?",
                               [(r["row_id"],) for r in rows])
            return [QueuedEvent(r["row_id"], r["source"], r["event_id"], r["rule_id"],
                                json.loads(r["raw"]) if r["raw"] else {},
                                datetime.fromisoformat(r["received_at"])) for r in rows]
        return self._tx(run)

    def reset_processing(self) -> int:
        return self._tx(lambda db: db.execute(
            "UPDATE events SET status = 'pending' WHERE status = 'processing'").rowcount)

    def pending_count(self) -> int:
        return self._query("SELECT COUNT(*) FROM events WHERE status IN ('pending', 'processing')")[0][0]

    def raw_of(self, source: str, event_id: str) -> dict | None:
        rows = self._query("SELECT raw FROM events WHERE source = ? AND event_id = ?", (source, event_id))
        return json.loads(rows[0]["raw"]) if rows and rows[0]["raw"] else None

    # ---- 판정 ----

    def save_judgment(self, rec: JudgmentRecord) -> None:
        def run(db):
            db.execute(
                "INSERT OR REPLACE INTO judgments (source, event_id, rule_id, verdict, confidence, ai_action, "
                "risk_score, mode, probs, model, latency_ms, judged_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (rec.source, rec.event_id, rec.rule_id, rec.verdict, rec.confidence, rec.ai_action, rec.risk_score,
                 rec.mode, json.dumps(rec.probs), rec.model, rec.latency_ms, rec.judged_at.isoformat()))
            db.execute("UPDATE events SET status = 'done', raw = NULL WHERE source = ? AND event_id = ?",
                       (rec.source, rec.event_id))
        self._tx(run)

    def get_judgment(self, source: str, event_id: str) -> JudgmentRecord | None:
        rows = self._query("SELECT * FROM judgments WHERE source = ? AND event_id = ?", (source, event_id))
        if not rows:
            return None
        r = rows[0]
        return JudgmentRecord(r["source"], r["event_id"], r["rule_id"], r["verdict"], r["confidence"],
                              r["ai_action"], r["risk_score"], r["mode"], json.loads(r["probs"]), r["model"],
                              r["latency_ms"], datetime.fromisoformat(r["judged_at"]))
