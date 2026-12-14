"""Judgment outputs: JSONL file and syslog (RFC 5424 over UDP or TCP)."""

from __future__ import annotations

import json
import logging
import os
import socket
import threading
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

from .models import DEFAULT_VERDICT_LABELS
from .store import JudgmentRecord

log = logging.getLogger(__name__)
_PRI = 134  # local0.info
CONNECT_TIMEOUT_S = 2.0
RETRY_AFTER_S = 30.0


def _round(v):
    return round(v, 4) if isinstance(v, float) else v


def _zulu(dt: datetime) -> str:
    """UTC ISO time with a Z; a time without an offset is taken as UTC."""
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    return dt.replace(tzinfo=None).isoformat() + "Z"


def _alert_zulu(dt: datetime | None) -> str | None:
    """The alert's own time can be anything a sender wrote, e.g. year 1 at +09:00, which has no UTC form."""
    try:
        return _zulu(dt) if dt else None
    except OverflowError:
        return None


def feedback_key(source: str, event_id: str) -> str:
    """One value an analyst can copy from the SIEM to label the alert (`feedback import`)."""
    return f"{source}:{event_id}"


def output_record(rec: JudgmentRecord, labels: Mapping[str, str] = DEFAULT_VERDICT_LABELS) -> dict:
    return {
        "event_id": rec.event_id, "source": rec.source, "rule_id": rec.rule_id, "verdict": rec.verdict,
        "confidence": _round(rec.confidence), "ai_action": rec.ai_action, "risk_score": rec.risk_score,
        "mode": rec.mode, "probs": {k: _round(v) for k, v in rec.probs.items()}, "model": rec.model,
        "judged_at": _zulu(rec.judged_at), "verdict_label": labels.get(rec.verdict, rec.verdict),
        "alert_time": _alert_zulu(rec.alert_time), "policy_rule": rec.policy_rule, "reason": rec.reason,
        "feedback_key": feedback_key(rec.source, rec.event_id),
    }


_IDENTITY_KEYS = ("event_id", "source", "rule_id", "alert_time")


def ai_fields(record: dict) -> dict:
    """The judgment part of an output record, without the keys that identify the alert."""
    return {k: v for k, v in record.items() if k not in _IDENTITY_KEYS}


FEEDBACK_FIELDS = ("label", "at")


def feedback_output(source: str, event_id: str, label: str, at: datetime, alert_time: datetime | None) -> dict:
    """What the indexer writes as ai.feedback, and what it needs to find the alert.

    No analyst name: everyone who can open the dashboard would see it."""
    return {"event_id": event_id, "source": source, "alert_time": _alert_zulu(alert_time),
            "feedback": {"label": label, "at": _zulu(at)}}


# The ai.probs keys integrations/wazuh/ai-mapping.json and ai-template.json map (the shipped questions' keys).
SHIPPED_PROB_KEYS = ("attack", "success", "failed", "benign")


def ai_field_paths(question_keys: Iterable[str]) -> frozenset[str]:
    """Every field a write may add under ai.*. An alert index must already map each one: the indexer role
    may not add mappings, so a write with an unmapped field is refused (HTTP 403)."""
    sample = ai_fields(output_record(JudgmentRecord("s", "e", "r", "fp", 0.0, "none", 0, "observe", {}, "m", 0.0,
                                                    datetime(2000, 1, 1, tzinfo=timezone.utc))))
    return frozenset({f"ai.{k}" for k in sample if k != "probs"} | {f"ai.probs.{k}" for k in question_keys}
                     | {f"ai.feedback.{k}" for k in FEEDBACK_FIELDS})


class OutputSink(Protocol):
    name: str

    def write(self, record: dict) -> None: ...  # raises on failure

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


def _resolve(host: str, port: int, protocol: str) -> list[tuple[int, tuple]]:
    """(family, address) pairs in the order the syslog sink uses them.

    UDP sends to the first address only and a receiver that is not there drops the message with no
    error, so IPv4 comes first: syslog receivers (Wazuh remoted, rsyslog) listen on IPv4 by default,
    while `localhost` often resolves to ::1 first. TCP keeps the resolver's order because
    socket.create_connection tries every address in turn.
    """
    kind = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
    seen: set[str] = set()
    out = []
    for family, _, _, _, addr in socket.getaddrinfo(host, port, type=kind):
        if addr[0] not in seen:
            seen.add(addr[0])
            out.append((family, addr))
    if protocol == "udp":
        out.sort(key=lambda t: t[0] != socket.AF_INET)
    return out


def syslog_addresses(host: str, port: int, protocol: str) -> list[str]:
    return [addr[0] for _, addr in _resolve(host, port, protocol)]


class SyslogSink:
    def __init__(self, host: str, port: int = 514, protocol: str = "udp", app_name: str = "siem-with-llm"):
        if protocol not in ("udp", "tcp"):
            raise ValueError(f"syslog protocol must be udp or tcp: {protocol!r}")
        self.host, self.port, self.protocol, self.app_name = host, int(port), protocol, app_name
        self.name = f"syslog:{host}:{self.port}/{protocol}"
        self._hostname = _hostname()
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._addr: tuple = ()
        self._turn = 0  # which resolved UDP address to use; moves on after a failure
        self._retry_at = 0.0  # monotonic time before which a failed target is not retried

    def _message(self, record: dict) -> bytes:
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        body = json.dumps(record, ensure_ascii=False)
        return f"<{_PRI}>1 {ts} {self._hostname} {self.app_name} - judgment - {body}".encode("utf-8")

    def write(self, record: dict) -> None:
        msg = self._message(record)
        with self._lock:
            if self._sock is None and time.monotonic() < self._retry_at:
                # Resolving or connecting again for every alert while the target is down stalls the worker.
                raise ConnectionError(f"{self.name}: waiting to retry after a failure")
            try:
                if self.protocol == "udp":
                    if self._sock is None:
                        self._addr = ()
                        targets = _resolve(self.host, self.port, "udp")
                        family, self._addr = targets[self._turn % len(targets)]
                        self._sock = socket.socket(family, socket.SOCK_DGRAM)
                        others = ", ".join(a[0] for _, a in targets if a != self._addr)
                        log.info("%s: sending to %s%s", self.name, self._addr[0],
                                 f" (the name also resolves to {others}, which gets nothing)" if others else "")
                    self._sock.sendto(msg, self._addr)
                    return
                if self._sock is None:
                    self._sock = socket.create_connection((self.host, self.port), timeout=CONNECT_TIMEOUT_S)
                self._sock.sendall(f"{len(msg)} ".encode("ascii") + msg)
            except OSError:
                if self._addr:  # e.g. IPv4 first on a host with IPv6 only: try the next address next time
                    self._turn += 1
                self._close_sock()
                self._retry_at = time.monotonic() + RETRY_AFTER_S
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


INDEXER_PASSWORD_ENV = "SIEM_WITH_LLM_INDEXER_PASSWORD"
_INDEXER_OPTIONS = ("index_pattern", "write_to_alert", "judgment_index", "ca_cert", "verify_hostname",
                    "max_wait_s", "sources")


def indexer_sink_name(url: str) -> str:
    """The indexer output's name; its database queue (outbox) is kept under it."""
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return f"wazuh_indexer:{parts.hostname}:{port}"


@dataclass(frozen=True)
class FeedbackTarget:
    """An indexer output that writes analyst labels into the alerts of these sources (None: every source)."""
    sink: str
    sources: frozenset[str] | None

    def wants(self, source: str) -> bool:
        return self.sources is None or source in self.sources


def feedback_targets(specs: Sequence[Mapping]) -> list[FeedbackTarget]:
    """Indexer outputs that write into the alerts. One writing to a separate index gets no labels: it writes each
    judgment as a whole document, so a judgment written after the label (a retry, a later run) would erase it."""
    return [FeedbackTarget(indexer_sink_name(spec["url"]),
                           None if spec.get("sources") is None else frozenset(spec["sources"]))
            for spec in specs if spec.get("type") == "wazuh_indexer" and spec.get("write_to_alert", True)]


def indexer_sink(spec: Mapping, env: Mapping[str, str], store=None, start_thread: bool = True) -> OutputSink:
    from .wazuh_indexer import WazuhIndexerSink  # imports this module

    var = spec.get("password_env") or INDEXER_PASSWORD_ENV
    password = env.get(var)
    if not password:
        raise ValueError(f"wazuh_indexer output: set the indexer password in the {var} environment variable")
    options = {k: spec[k] for k in _INDEXER_OPTIONS if k in spec}
    return WazuhIndexerSink(spec["url"], spec["username"], password, store=store, start_thread=start_thread,
                            **options)


def build_sinks(specs: Sequence[Mapping], env: Mapping[str, str] | None = None, store=None) -> list[OutputSink]:
    """`store` (siem_with_llm.store.Store) keeps the indexer's queue across restarts."""
    env = os.environ if env is None else env
    sinks: list[OutputSink] = []
    try:
        for spec in specs:
            kind = spec.get("type")
            if kind == "jsonl":
                sinks.append(JsonlSink(Path(spec["path"])))
            elif kind == "syslog":
                sinks.append(SyslogSink(spec["host"], int(spec.get("port", 514)), spec.get("protocol", "udp")))
            elif kind == "wazuh_indexer":
                sinks.append(indexer_sink(spec, env, store))
            else:
                raise ValueError(f"unknown output type: {kind!r} (expected jsonl, syslog or wazuh_indexer)")
    except Exception:
        for s in sinks:
            s.close()
        raise
    return sinks
