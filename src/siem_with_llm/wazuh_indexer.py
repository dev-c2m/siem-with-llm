"""Writes judgments into the Wazuh indexer (OpenSearch).

By default the judgment is added to the original alert document as an `ai` object. The alert is
often not indexed yet when the judgment is ready (Filebeat ships it a few seconds later), so writes
are queued and retried in a background thread until the alert shows up or max_wait_s passes.
"""

from __future__ import annotations

import base64
import json
import logging
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from .outputs import ai_fields

log = logging.getLogger(__name__)

_UPDATE_SCRIPT = "ctx._source.ai = params.ai"


@dataclass
class _Entry:
    record: dict
    first_seen: float
    next_try: float
    attempt: int = 0


class _NotIndexedYet(Exception):
    pass


class WazuhIndexerSink:
    def __init__(self, url: str, username: str, password: str, *, index_pattern: str = "wazuh-alerts-4.x-*",
                 write_to_alert: bool = True, judgment_index: str = "siem-with-llm-judgments",
                 ca_cert: str | None = None, verify_hostname: bool = True, max_wait_s: float = 300.0,
                 retry_delays_s: Sequence[float] = (2, 5, 10, 30, 60), timeout_s: float = 10.0,
                 clock: Callable[[], float] = time.monotonic, start_thread: bool = True,
                 max_pending: int = 10000, poll_s: float = 0.5):
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"indexer url must be http(s)://host[:port]: {url!r}")
        self.url = url.rstrip("/")
        self.index_pattern, self.write_to_alert, self.judgment_index = index_pattern, write_to_alert, judgment_index
        self.max_wait_s, self.retry_delays_s, self.timeout_s = max_wait_s, tuple(retry_delays_s), timeout_s
        self.max_pending, self._clock = max_pending, clock
        port = parts.port or (443 if parts.scheme == "https" else 80)
        self.name = f"wazuh_indexer:{parts.hostname}:{port}"
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        self._auth = f"Basic {token}"
        handlers: list = [urllib.request.ProxyHandler({})]
        if parts.scheme == "https":
            ctx = ssl.create_default_context(cafile=ca_cert)
            if not verify_hostname:
                ctx.check_hostname = False  # the certificate chain is still verified
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self._opener = urllib.request.build_opener(*handlers)
        self._queue: deque[_Entry] = deque()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        if start_thread:
            self._thread = threading.Thread(target=self._run, args=(poll_s,), name=self.name, daemon=True)
            self._thread.start()

    @property
    def pending(self) -> int:
        with self._lock:
            return len(self._queue)

    def write(self, record: dict) -> None:
        now = self._clock()
        with self._lock:
            if len(self._queue) >= self.max_pending:
                log.warning("%s: queue full, dropped judgment for event %s", self.name, record.get("event_id"))
                return
            self._queue.append(_Entry(record, now, now))

    def process_due(self) -> int:
        now = self._clock()
        with self._lock:
            due = [e for e in self._queue if e.next_try <= now]
            if due:
                self._queue = deque(e for e in self._queue if e.next_try > now)
        done, retry = 0, []
        for e in due:
            eid = e.record.get("event_id")
            try:
                self._send(e.record)
                done += 1
                continue
            except _NotIndexedYet:
                log.debug("%s: event %s not indexed yet", self.name, eid)
            except urllib.error.HTTPError as exc:
                log.warning("%s: event %s: HTTP %s", self.name, eid, exc.code)
            except (OSError, ValueError) as exc:
                log.warning("%s: event %s: %s", self.name, eid, type(exc).__name__)
            now = self._clock()
            if now - e.first_seen >= self.max_wait_s:
                log.warning("%s: gave up on event %s after %d attempts", self.name, eid, e.attempt + 1)
                done += 1
                continue
            e.next_try = now + self.retry_delays_s[min(e.attempt, len(self.retry_delays_s) - 1)]
            e.attempt += 1
            retry.append(e)
        if retry:
            with self._lock:
                self._queue.extend(retry)
        return done

    def _send(self, record: dict) -> None:
        eid = str(record["event_id"])
        if self.write_to_alert:
            body = {"query": {"term": {"id": eid}},
                    "script": {"lang": "painless", "source": _UPDATE_SCRIPT, "params": {"ai": ai_fields(record)}}}
            path = f"/{self.index_pattern}/_update_by_query?conflicts=proceed&refresh=false"
            if self._request("POST", path, body).get("updated", 0) < 1:
                raise _NotIndexedYet
        else:
            body = {"event_id": eid, "source": record.get("source"), "rule_id": record.get("rule_id"),
                    "ai": ai_fields(record)}
            self._request("PUT", f"/{self.judgment_index}/_doc/{quote(eid, safe='')}", body)

    def _request(self, method: str, path: str, body: dict) -> dict:
        req = urllib.request.Request(self.url + path, data=json.dumps(body).encode("utf-8"), method=method,
                                     headers={"Content-Type": "application/json", "Authorization": self._auth})
        with self._opener.open(req, timeout=self.timeout_s) as resp:
            raw = resp.read()
        return json.loads(raw) if raw else {}

    def _run(self, poll_s: float) -> None:
        while not self._stop.wait(poll_s):
            try:
                self.process_due()
            except Exception as exc:  # keep the thread alive; the next tick retries
                log.error("%s: unexpected error: %s", self.name, type(exc).__name__)

    def close(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=self.timeout_s + 1)
        left = self.pending
        if left:
            log.warning("%s: closed with %d judgments not written", self.name, left)
