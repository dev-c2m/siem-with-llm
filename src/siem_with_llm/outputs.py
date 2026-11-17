"""판정 결과 출력: JSONL 파일, syslog(RFC 5424, UDP 또는 TCP)."""

from __future__ import annotations

import json
import socket
import threading
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

from .store import JudgmentRecord

_PRI = 134  # local0.info


def _round(v):
    return round(v, 4) if isinstance(v, float) else v


def _zulu(dt: datetime) -> str:
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    return dt.replace(tzinfo=None).isoformat() + "Z"


def output_record(rec: JudgmentRecord) -> dict:
    return {
        "event_id": rec.event_id, "source": rec.source, "rule_id": rec.rule_id, "verdict": rec.verdict,
        "confidence": _round(rec.confidence), "ai_action": rec.ai_action, "risk_score": rec.risk_score,
        "mode": rec.mode, "probs": {k: _round(v) for k, v in rec.probs.items()}, "model": rec.model,
        "judged_at": _zulu(rec.judged_at),
    }


class OutputSink(Protocol):
    name: str

    def write(self, record: dict) -> None: ...  # 실패하면 예외

    def close(self) -> None: ...


class JsonlSink:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.name = f"jsonl:{self.path.name}"
        self._lock = threading.Lock()
        self._f = self.path.open("a", encoding="utf-8", newline="\n")

    def write(self, record: dict) -> None:
        with self._lock:
            self._f.write(json.dumps(record, ensure_ascii=False) + "\n")
            self._f.flush()

    def close(self) -> None:
        with self._lock:
            self._f.close()


def _hostname() -> str:
    h = socket.gethostname().strip().replace(" ", "-")
    return h[:255] or "-"


class SyslogSink:
    def __init__(self, host: str, port: int = 514, protocol: str = "udp", app_name: str = "siem-with-llm"):
        if protocol not in ("udp", "tcp"):
            raise ValueError(f"syslog protocol은 udp 또는 tcp: {protocol!r}")
        self.host, self.port, self.protocol, self.app_name = host, int(port), protocol, app_name
        self.name = f"syslog:{host}:{self.port}/{protocol}"
        self._hostname = _hostname()
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None

    def _message(self, record: dict) -> bytes:
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        body = json.dumps(record, ensure_ascii=False)
        return f"<{_PRI}>1 {ts} {self._hostname} {self.app_name} - judgment - {body}".encode("utf-8")

    def write(self, record: dict) -> None:
        msg = self._message(record)
        with self._lock:
            if self.protocol == "udp":
                if self._sock is None:
                    self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                self._sock.sendto(msg, (self.host, self.port))
                return
            try:
                if self._sock is None:
                    self._sock = socket.create_connection((self.host, self.port), timeout=5)
                self._sock.sendall(f"{len(msg)} ".encode("ascii") + msg)
            except OSError:
                self._close_sock()  # 다음 쓰기에서 다시 연결
                raise

    def _close_sock(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def close(self) -> None:
        with self._lock:
            self._close_sock()


def build_sinks(specs: Sequence[Mapping]) -> list[OutputSink]:
    sinks: list[OutputSink] = []
    for spec in specs:
        kind = spec.get("type")
        if kind == "jsonl":
            sinks.append(JsonlSink(Path(spec["path"])))
        elif kind == "syslog":
            sinks.append(SyslogSink(spec["host"], int(spec.get("port", 514)), spec.get("protocol", "udp")))
        else:
            raise ValueError(f"모르는 output type: {kind!r} (가능: jsonl, syslog)")
    return sinks
