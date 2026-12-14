"""Writes judgments into the Wazuh indexer (OpenSearch).

By default the judgment is added to the original alert document as an `ai` object. The alert is
often not indexed yet when the judgment is ready (Filebeat ships it a few seconds later), so writes
are queued and retried in a background thread until the alert shows up or max_wait_s passes.
With a store, the queue is also kept in the database, so a restart does not lose it.

Queued judgments go out in batches: one _msearch finds the alerts' _index and _id, one _bulk writes
them. _update_by_query is not used: each call holds a scroll context per shard for minutes, so under
load it ran into the cluster's scroll limit (500) after about 80 alerts and then wrote ~80 per 5 min.

Failures that are about the indexer rather than one alert (unreachable, wrong password, missing
permission, overloaded) pause all writes with a backoff and are logged once, not once per alert.
That time does not count toward max_wait_s, and after it every alert gets max_wait_s again.

Analyst labels take the same path into the alert's ai.feedback. They are queued in the database by
whoever records them (`feedback import` runs in another process), so the sink reads them from there.
Each script changes only its own part of ai, so a judgment and a label for one alert may arrive in
either order.
"""

from __future__ import annotations

import base64
import http.client
import json
import logging
import ssl
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlsplit

from .mapping import SCOPE_SEP
from .outputs import SHIPPED_PROB_KEYS, ai_field_paths, ai_fields, indexer_sink_name

log = logging.getLogger(__name__)

# Replaces ai but keeps a label written before it.
JUDGMENT_SCRIPT = ("Map ai = new HashMap(params.ai); def old = ctx._source.ai; "
                   "if (old instanceof Map && old.get('feedback') != null) { "
                   "ai.put('feedback', old.get('feedback')); } "
                   "ctx._source.ai = ai;")
# Sets only ai.feedback; an alert not judged yet gets an ai object.
FEEDBACK_SCRIPT = ("if (!(ctx._source.ai instanceof Map)) { ctx._source.ai = new HashMap(); } "
                   "ctx._source.ai.put('feedback', params.feedback);")
_INDEXER_WIDE_HTTP = frozenset({401, 403, 429})
_MAPPING_PUT = "indices:admin/mapping/put"
_BATCH = 200  # judgments and labels per _msearch and per _bulk
_STILL_FAILING_LOG_S = 300.0
_DAY_INDEX_FALLBACK_S = 60.0
_FEEDBACK_POLL_S = 2.0
# `check` status when only older alert indices lack ai fields: judgments still work, old alerts' labels do not,
# so it warns without failing the run.
_OLD_INDEX_UNMAPPED = "WARN"
# The newest judged alert stands for "the current index" only while it is believable: an alert time far in
# the future (a wrong agent clock) or a day-old memory would let the current index's missing mapping pass
# as an old index's, so its writes would be given up one by one instead of pausing.
_FUTURE_SLACK = timedelta(hours=1)
_NEWEST_JUDGED_TTL_S = 86400.0


@dataclass
class _Entry:
    record: dict
    first_seen: float
    next_try: float
    attempt: int = 0
    row_id: int | None = None  # its outbox row, when the sink has a store
    kind: str = "judgment"  # or "feedback": an analyst label for ai.feedback
    last_reason: str = ""  # why the last try failed, for the give-up message ("": alert not indexed yet)


def _what(entries: Collection[_Entry]) -> str:
    """'3 judgments', '1 label' or '3 judgments and 1 label'."""
    labels = sum(e.kind == "feedback" for e in entries)
    judgments = len(entries) - labels
    parts = [_count(judgments, "judgment", "judgments")] if judgments or not labels else []
    if labels:
        parts.append(_count(labels, "label", "labels"))
    return " and ".join(parts)


def _reason(err) -> str:
    """'type: reason' of an OpenSearch error object (its first root cause), shortened; '' if absent."""
    if not isinstance(err, dict):
        return ""
    cause = (err.get("root_cause") or [err])[0]
    if not isinstance(cause, dict):
        return ""
    return f"{cause.get('type', '')}: {str(cause.get('reason', ''))[:200]}"


def _error_reason(exc: urllib.error.HTTPError) -> str:
    """OpenSearch's error type and reason (e.g. the missing permission), shortened; '' if absent."""
    try:
        return _reason(json.loads(exc.read(65536)).get("error"))
    except (OSError, ValueError, AttributeError):
        return ""


def _check_reason(exc: Exception) -> str:
    """A failed request for a person to read: OpenSearch's reason, or what went wrong with the connection."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code} {_error_reason(exc)}".rstrip()
    reason = getattr(exc, "reason", None) or exc
    return f"{type(exc).__name__}: {reason}"[:200]


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _shown(names: Sequence[str], at_most: int = 6) -> str:
    more = len(names) - at_most
    return ", ".join(names[:at_most]) + (f" and {more} more" if more > 0 else "")


def _status_kind(status: int) -> str:
    return "indexer" if status in _INDEXER_WIDE_HTTP or status >= 500 else "event"


def _item_kind(status: int, reason: str, others_ok: bool) -> str:
    """One _msearch or _bulk item's failure: "indexer" | "event".

    Only overload and missing permission stop every write. Anything else that items beside it got
    past (a read-only old index, an unavailable shard) is that alert's own problem, so it backs off
    and is given up alone instead of holding up the rest. A missing field mapping is sorted out
    before this (_unmapped_kind)."""
    if status in (401, 429) or reason.startswith("security_exception"):
        return "indexer"
    return "indexer" if status >= 500 and not others_ok else "event"


def _is_unmapped(reason: str) -> bool:
    """The write needs a field the index does not map, and the role may not add mappings."""
    return reason.startswith("security_exception") and _MAPPING_PUT in reason


def _alert_dt(value: object) -> datetime | None:
    """An output record's alert_time as an aware datetime (UTC if it names no zone); None if absent or bad."""
    if not isinstance(value, str) or not value:
        return None
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _exc_kind(exc: Exception) -> tuple[str, str]:
    """("indexer" | "event", reason) for a request that failed as a whole."""
    if isinstance(exc, urllib.error.HTTPError):
        return _status_kind(exc.code), f"HTTP {exc.code} {_error_reason(exc)}".rstrip()
    if isinstance(exc, (OSError, http.client.HTTPException)):
        return "indexer", type(exc).__name__
    return "event", type(exc).__name__


def _alert_query(event_id: str) -> dict:
    """The Wazuh mapping keys alerts by "<id>@<manager name>"; ids from before that are the bare alert id."""
    alert_id, sep, manager = event_id.partition(SCOPE_SEP)
    if not sep:
        return {"term": {"id": event_id}}
    return {"bool": {"filter": [{"term": {"id": alert_id}}, {"term": {"manager.name": manager}}]}}


def target_indices(pattern: str, alert_time: str | None) -> str:
    """The alert's daily index and the day before, from its UTC time; the whole pattern if that is unknown.

    Wazuh names daily indices after the alert's timestamp, so searching every day the pattern matches
    is wasted work on a cluster that keeps months of alerts. The day before covers clock skew at midnight.
    """
    t = _alert_dt(alert_time)
    if not pattern.endswith("*") or "," in pattern or t is None:
        return pattern
    day = t.astimezone(timezone.utc)
    prefix = pattern[:-1]
    return ",".join(f"{prefix}{d:%Y.%m.%d}" for d in (day, day - timedelta(days=1)))


def indexer_ssl_context(ca_cert: str | None, verify_hostname: bool = True) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca_cert)
    # The root CA generated by the Wazuh installer has no keyUsage extension, which X509 strict mode
    # (on by default since Python 3.13) rejects. The chain and signatures are still verified.
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    if not verify_hostname:
        ctx.check_hostname = False
    return ctx


class WazuhIndexerSink:
    def __init__(self, url: str, username: str, password: str, *, index_pattern: str = "wazuh-alerts-4.x-*",
                 write_to_alert: bool = True, judgment_index: str = "siem-with-llm-judgments",
                 ca_cert: str | None = None, verify_hostname: bool = True, max_wait_s: float = 300.0,
                 retry_delays_s: Sequence[float] = (2, 5, 10, 30, 60), timeout_s: float = 30.0,
                 clock: Callable[[], float] = time.monotonic, start_thread: bool = True,
                 max_pending: int = 100_000, poll_s: float = 0.5, sources: Collection[str] | None = None,
                 store=None, wall_clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"indexer url must be http(s)://host[:port]: {url!r}")
        self.url = url.rstrip("/")
        self.index_pattern, self.write_to_alert, self.judgment_index = index_pattern, write_to_alert, judgment_index
        self.max_wait_s, self.retry_delays_s, self.timeout_s = max_wait_s, tuple(retry_delays_s), timeout_s
        self.max_pending, self._clock, self._wall_clock = max_pending, clock, wall_clock
        self.sources = None if sources is None else frozenset(sources)  # None: every source
        self.name = indexer_sink_name(url)
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        self._auth = f"Basic {token}"
        handlers: list = [urllib.request.ProxyHandler({})]
        if parts.scheme == "https":
            handlers.append(urllib.request.HTTPSHandler(context=indexer_ssl_context(ca_cert, verify_hostname)))
        self._opener = urllib.request.build_opener(*handlers)
        self._queue: deque[_Entry] = deque()
        self._in_flight: list[_Entry] = []  # taken out of the queue by the pass that is writing them
        self._lock = threading.Lock()
        self._stop = threading.Event()
        # Indexer-wide failure state; only the processing thread touches it.
        self._failures = 0
        self._paused_until = 0.0
        self._down_reason: str | None = None
        self._down_logged_at = 0.0
        self._narrow = True  # off once an alert turns up outside its day index
        # An outage must not use up an alert's max_wait_s: after it, Wazuh itself needs time to catch up.
        self._recovered_at = float("-inf")
        self._given_up = 0
        self._dropped = 0
        self._unmapped_logged: dict[str, float] = {}  # index -> when its missing mapping was last logged
        # (alert time, index, when remembered) of the newest alert whose judgment was written, to tell an old
        # index from the current one
        self._newest_judged: tuple[datetime, str, float] | None = None
        self._store = store  # siem_with_llm.store.Store: the queue survives a restart
        self._next_feedback_poll = float("-inf")
        if store is not None:
            now = self._clock()
            for row_id, record, _, _ in store.outbox_load(self.name, max_pending, kind="judgment"):
                self._queue.append(_Entry(record, now, now, row_id=row_id))
            if self._queue:
                log.info("%s: %d judgments from before the restart are waiting to be written",
                         self.name, len(self._queue))
        self._fallback_after_s = min(_DAY_INDEX_FALLBACK_S, max_wait_s / 2)
        self._thread: threading.Thread | None = None
        if start_thread:
            self._thread = threading.Thread(target=self._run, args=(poll_s,), name=self.name, daemon=True)
            self._thread.start()

    def problem(self) -> str | None:
        """For the health check: a fixed phrase while the indexer cannot be written to."""
        return "wazuh_indexer output failing" if self._down_reason is not None else None

    @property
    def pending(self) -> int:
        with self._lock:
            return len(self._queue) + len(self._in_flight)

    def stats(self) -> dict[str, float]:
        now = self._clock()
        with self._lock:
            waiting = list(self._queue) + self._in_flight
            oldest = max((now - e.first_seen for e in waiting), default=0.0)
            return {"pending": len(waiting), "oldest_s": round(oldest, 3),
                    "given_up": self._given_up, "dropped": self._dropped}

    def write(self, record: dict) -> None:
        if self.sources is not None and record.get("source") not in self.sources:
            return
        now = self._clock()
        with self._lock:
            if len(self._queue) >= self.max_pending:
                self._dropped += 1
                log.warning("%s: queue full, dropped judgment for event %s", self.name, record.get("event_id"))
                return
        row_id = None
        if self._store is not None:
            try:
                row_id = self._store.outbox_add(self.name, record, time.time())
            except Exception:  # noqa: BLE001 - still try to write it from memory
                log.exception("%s: could not save judgment for event %s; it is lost on restart",
                              self.name, record.get("event_id"))
        with self._lock:
            self._queue.append(_Entry(record, now, now, row_id=row_id))

    def _wants_feedback(self, record: dict) -> bool:
        return self.write_to_alert and (self.sources is None or record.get("source") in self.sources)

    def _still_current(self, record: dict) -> bool:
        """False for a label the analyst has since changed. Its row may outlive the newer one's when deleting it
        failed, and writing it again would bring the old label back. A label given under a bare id moves to the
        full id once the alert is judged (worker._early_bare_label), so that is where its current value is."""
        source, event_id = record.get("source"), str(record.get("event_id"))
        label = (record.get("feedback") or {}).get("label")
        current = self._store.feedback_label(source, event_id)
        if current is not None:
            return current == label
        if SCOPE_SEP in event_id:
            return True
        moved = self._store.scoped_feedback_labels(source, event_id, SCOPE_SEP)
        return not moved or label in moved

    def _poll_feedback(self, now: float) -> None:
        """Queues labels added to the database since the last look; only the newest label of an alert is kept.

        Every feedback row is read, not only those after the last id seen: SQLite gives the id of a deleted
        last row out again. The rows are few, as each is deleted once written."""
        if self._store is None or now < self._next_feedback_poll:
            return
        self._next_feedback_poll = now + _FEEDBACK_POLL_S
        try:
            rows = self._store.outbox_load(self.name, self.max_pending, kind="feedback")
            newest: dict[tuple, int] = {}
            for row_id, record, _, _ in rows:
                newest[(record.get("source"), record.get("event_id"))] = row_id
            keep = {row_id for row_id, record, _, _ in rows
                    if self._wants_feedback(record) and newest[(record.get("source"), record.get("event_id"))] == row_id
                    and self._still_current(record)}
        except Exception:  # noqa: BLE001 - the next look tries again
            log.exception("%s: could not read analyst labels from the database", self.name)
            return
        with self._lock:
            # A label replaced by a newer one must not be written after it, e.g. on a retry.
            self._queue = deque(e for e in self._queue if e.kind != "feedback" or e.row_id in keep)
            queued = {e.row_id for e in self._queue if e.kind == "feedback"}
            for row_id, record, _, _ in rows:
                if row_id in keep and row_id not in queued:
                    self._queue.append(_Entry(record, now, now, row_id=row_id, kind="feedback"))
        dropped = [row_id for row_id, *_ in rows if row_id not in keep]
        if dropped:
            log.debug("%s: %d labels changed since or not for this output", self.name, len(dropped))
            self._delete_rows(dropped)

    def process_due(self) -> int:
        now = self._clock()
        self._poll_feedback(now)
        if now < self._paused_until:
            return 0
        with self._lock:
            due = [e for e in self._queue if e.next_try <= now]
            if due:
                self._queue = deque(e for e in self._queue if e.next_try > now)
                self._in_flight = due
        done, tried, untried, written = 0, [], deque(due), []
        down = False
        try:
            while untried and not down:
                if self.write_to_alert:
                    chunk = [untried.popleft() for _ in range(min(_BATCH, len(untried)))]
                    try:
                        results = self._write_batch(chunk, now)
                    except Exception as exc:  # noqa: BLE001 - one bad record or response must not lose the queue
                        results = [(e, "event", type(exc).__name__) for e in chunk]
                else:
                    e = untried.popleft()
                    results = [(e, *self._attempt(e.record, self._age(e, now)))]
                now = self._clock()
                wide = None
                for e, kind, reason in results:
                    if kind == "ok":
                        done += 1
                        written.append(e)
                        continue
                    tried.append(e)
                    e.last_reason = reason
                    if kind == "indexer":
                        wide = wide or reason  # its own retries start over once the pause ends
                        continue
                    eid = e.record.get("event_id")
                    if kind == "wait":
                        log.debug("%s: event %s not indexed yet", self.name, eid)
                    elif kind == "unmapped":
                        log.debug("%s: event %s: %s", self.name, eid, reason)  # logged once per index
                    else:
                        log.log(logging.WARNING if e.attempt == 0 else logging.DEBUG,
                                "%s: event %s: %s", self.name, eid, reason)
                    e.next_try = now + self._delay(e.attempt)
                    e.attempt += 1
                if wide is None:
                    self._indexer_up()
                else:
                    down = True  # the rest waits for the pause instead of each hitting the same failure
                    self._indexer_down(wide, now, self.pending - len(written))  # pending counts this pass too
        finally:
            expired = self._requeue(tried + list(untried), self._clock(), expire=not down)
            done += len(expired)
            self._forget(written + expired)
        return done

    def _age(self, e: _Entry, now: float) -> float:
        """How long the alert has had to appear in the index while the indexer was reachable."""
        return now - max(e.first_seen, self._recovered_at)

    def _forget(self, entries: list[_Entry]) -> None:
        self._delete_rows([e.row_id for e in entries if e.row_id is not None])

    def _delete_rows(self, row_ids: list[int]) -> None:
        if self._store is None:
            return
        try:
            self._store.outbox_delete(row_ids)
        except Exception:  # noqa: BLE001 - at worst they are written again after a restart
            log.exception("%s: could not remove finished writes from the database", self.name)

    def _attempt(self, record: dict, age_s: float) -> tuple[str, str]:
        """Separate-index mode, one judgment: ("ok" | "event" | "indexer", reason).

        "indexer" means no judgment can be written now."""
        try:
            self._send(record)
            return "ok", ""
        except Exception as exc:  # noqa: BLE001 - one bad record or response must not lose the queue
            return _exc_kind(exc)

    def _write_batch(self, chunk: list[_Entry], now: float) -> list[tuple[_Entry, str, str]]:
        """Alert mode: finds and writes up to _BATCH judgments and labels;
        (entry, "ok" | "wait" | "event" | "unmapped" | "indexer", reason)."""
        targets = [target_indices(self.index_pattern, e.record.get("alert_time")) if self._narrow
                   else self.index_pattern for e in chunk]
        try:
            found = self._find(chunk, targets)
        except Exception as exc:  # noqa: BLE001 - classified like any failed request
            kind, reason = _exc_kind(exc)
            return [(e, kind, reason) for e in chunk]
        # Index names may not end in the day (another pattern, monthly rotation): after a while, look
        # everywhere, and if the alert is there, stop guessing.
        late = [i for i, (e, t) in enumerate(zip(chunk, targets))
                if found[i][0] == "wait" and t != self.index_pattern and self._age(e, now) >= self._fallback_after_s]
        if late:
            try:
                wider = self._find([chunk[i] for i in late], [self.index_pattern] * len(late))
            except Exception as exc:  # noqa: BLE001
                kind, reason = _exc_kind(exc)
                wider = [(kind, reason)] * len(late)
            for i, res in zip(late, wider):
                found[i] = res
            hit = next((chunk[i] for i, res in zip(late, wider) if res[0] == "hit"), None)
            if hit is not None and self._narrow:
                self._narrow = False
                log.warning("%s: event %s was not in its day index (%s); searching all of %s from now on",
                            self.name, hit.record.get("event_id"), targets[chunk.index(hit)], self.index_pattern)
        results: list[tuple[_Entry, str, str]] = []
        lines: list[dict] = []
        sent: list[_Entry] = []
        for e, res in zip(chunk, found):
            if res[0] != "hit":
                results.append((e, res[0], res[1] if res[0] != "wait" else ""))
                continue
            index, doc_id = res[1]
            if e.kind == "feedback":
                script = {"lang": "painless", "source": FEEDBACK_SCRIPT,
                          "params": {"feedback": e.record.get("feedback")}}
            else:
                script = {"lang": "painless", "source": JUDGMENT_SCRIPT, "params": {"ai": ai_fields(e.record)}}
            pair = [{"update": {"_index": index, "_id": doc_id, "retry_on_conflict": 3}}, {"script": script}]
            try:
                json.dumps(pair)
            except (TypeError, ValueError) as exc:
                results.append((e, "event", type(exc).__name__))
                continue
            lines += pair
            sent.append(e)
        if not sent:
            return results
        try:
            items = self._request("POST", "/_bulk?refresh=false", lines).get("items") or []
        except Exception as exc:  # noqa: BLE001
            kind, reason = _exc_kind(exc)
            return results + [(e, kind, reason) for e in sent]
        answered = [items[n].get("update", {}) if n < len(items) and isinstance(items[n], dict) else {}
                    for n in range(len(sent))]
        index_of = {id(e): res[1][0] for e, res in zip(chunk, found) if res[0] == "hit"}
        any_ok = any(200 <= item.get("status", 0) < 300 for item in answered)
        for e, item in zip(sent, answered):
            if e.kind == "judgment" and 200 <= item.get("status", 0) < 300:
                self._judged(e, index_of[id(e)])
        unmapped: dict[str, list[_Entry]] = {}
        for e, item in zip(sent, answered):
            status = item.get("status", 0)
            if 200 <= status < 300:
                results.append((e, "ok", ""))
            elif status == 404:  # the alert went away between the search and the write
                results.append((e, "wait", ""))
            elif not status:
                results.append((e, "event", "no answer for it"))
            else:
                err = _reason(item.get("error"))
                reason = f"HTTP {status} {err}".rstrip()
                if _is_unmapped(err):
                    index = index_of[id(e)]
                    kind = self._unmapped_kind(e, index)
                    if kind == "unmapped":
                        unmapped.setdefault(index, []).append(e)
                        reason = f"{index} lacks a field mapping (HTTP 403)"
                    else:
                        reason = f"{reason}; {index} lacks a field mapping: {self._mapping_hint()}"
                    results.append((e, kind, reason))
                else:
                    results.append((e, _item_kind(status, err, any_ok), reason))
        for index, entries in unmapped.items():
            self._warn_unmapped(index, entries)
        return results

    def _judged(self, e: _Entry, index: str) -> None:
        t = _alert_dt(e.record.get("alert_time"))
        if t is None or t > self._wall_clock() + _FUTURE_SLACK:
            return
        newest = self._newest_remembered()
        if newest is None or t > newest[0]:
            self._newest_judged = (t, index, self._clock())

    def _newest_remembered(self) -> tuple[datetime, str, float] | None:
        if self._newest_judged is not None and self._clock() - self._newest_judged[2] >= _NEWEST_JUDGED_TTL_S:
            self._newest_judged = None
        return self._newest_judged

    def _unmapped_kind(self, e: _Entry, index: str) -> str:
        """A missing field mapping: "unmapped" (that alert waits and is given up) or "indexer" (stop all writes).

        A label goes to whatever index its alert is in, often an old one the mapping was never applied to:
        that must not stop the rest. A judgment stops everything unless the judgment of a newer alert went
        to another index, in this batch or before: then this index is an old one (e.g. yesterday's, for an
        alert judged after midnight) and new alerts are not affected. Index names are not compared: they
        need not sort by age (rollover names, unpadded numbers)."""
        if e.kind == "feedback":
            return "unmapped"
        t = _alert_dt(e.record.get("alert_time"))
        newer = self._newest_remembered()
        if t is not None and newer is not None and newer[0] > t and newer[1] != index:
            return "unmapped"
        return "indexer"

    def _mapping_hint(self) -> str:
        return (f"as an admin, apply integrations/wazuh/ai-mapping.json to every index of {self.index_pattern} "
                "and load ai-template.json again (see `siem-with-llm check`)")

    def _warn_unmapped(self, index: str, entries: list[_Entry]) -> None:
        """One line per index, not per alert: a backlog of labels for old alerts can be hundreds."""
        now = self._clock()
        if now - self._unmapped_logged.get(index, float("-inf")) < _STILL_FAILING_LOG_S:
            return
        self._unmapped_logged[index] = now
        log.warning("%s: %s could not be written: %s lacks a mapping for a new ai field (HTTP 403 %s); %s. "
                    "They are retried and given up after %.0fs", self.name, _what(entries), index, _MAPPING_PUT,
                    self._mapping_hint(), self.max_wait_s)

    def _find(self, entries: list[_Entry], targets: list[str]) -> list[tuple]:
        """One _msearch: per entry ("hit", (index, id)) | ("wait", "") | ("event" | "indexer", reason)."""
        lines: list[dict] = []
        for e, target in zip(entries, targets):
            lines.append({"index": target, "ignore_unavailable": True, "allow_no_indices": True})
            lines.append({"query": _alert_query(str(e.record["event_id"])), "size": 1, "_source": False})
        answers = self._request("POST", "/_msearch", lines).get("responses") or []
        answers = [answers[n] if n < len(answers) and isinstance(answers[n], dict) else None
                   for n in range(len(entries))]
        any_ok = any(ans is not None and "error" not in ans for ans in answers)
        out: list[tuple] = []
        for ans in answers:
            if ans is None:
                out.append(("event", "no answer for it"))
            elif "error" in ans:
                status = int(ans.get("status") or 500)
                err = _reason(ans["error"])
                out.append((_item_kind(status, err, any_ok), f"HTTP {status} {err}".rstrip()))
            else:
                hits = (ans.get("hits") or {}).get("hits") or []
                out.append(("hit", (hits[0]["_index"], hits[0]["_id"])) if hits else ("wait", ""))
        return out

    def _delay(self, attempt: int) -> float:
        return self.retry_delays_s[min(attempt, len(self.retry_delays_s) - 1)]

    def _requeue(self, entries: list[_Entry], now: float, expire: bool = True) -> list[_Entry]:
        """Puts entries back; returns those given up (not indexed within max_wait_s). None while the
        indexer is down: that time does not count."""
        keep, expired = [], []
        for e in entries:
            (expired if expire and self._age(e, now) >= self.max_wait_s else keep).append(e)
        if expired:
            self._given_up += len(expired)
            e = expired[0]
            log.warning("%s: gave up on %s not written within %.0fs (e.g. event %s: %s)",
                        self.name, _what(expired), self.max_wait_s, e.record.get("event_id"),
                        e.last_reason or "the alert was not in the index")
        with self._lock:
            self._queue.extend(keep)
            self._in_flight = []
        return expired

    def _indexer_down(self, reason: str, now: float, waiting: int) -> None:
        self._paused_until = now + self._delay(self._failures)
        self._failures += 1
        if reason != self._down_reason:
            log.warning("%s: indexer failing (%s); %d writes waiting, retrying with backoff",
                        self.name, reason, waiting)
            self._down_reason, self._down_logged_at = reason, now
        elif now - self._down_logged_at >= _STILL_FAILING_LOG_S:
            log.warning("%s: indexer still failing (%s); %d writes waiting", self.name, reason, waiting)
            self._down_logged_at = now

    def _indexer_up(self) -> None:
        if self._down_reason is not None:
            log.info("%s: indexer reachable again", self.name)
            self._recovered_at = self._clock()
        self._failures, self._paused_until, self._down_reason = 0, 0.0, None

    def _send(self, record: dict) -> None:
        """Separate-index mode: one judgment document."""
        eid = str(record["event_id"])
        body = {"event_id": eid, "source": record.get("source"), "rule_id": record.get("rule_id"),
                "ai": ai_fields(record)}
        doc_id = quote(f"{record.get('source')}:{eid}", safe="")
        self._request("PUT", f"/{self.judgment_index}/_doc/{doc_id}", body)

    def _request(self, method: str, path: str, body: dict | list[dict] | None) -> dict:
        """A dict is sent as JSON, a list as NDJSON (one object per line, for _msearch and _bulk)."""
        headers = {"Authorization": self._auth}
        data = None
        if isinstance(body, list):
            data, headers["Content-Type"] = "".join(json.dumps(x) + "\n" for x in body), "application/x-ndjson"
        elif body is not None:
            data, headers["Content-Type"] = json.dumps(body), "application/json"
        req = urllib.request.Request(self.url + path, data=None if data is None else data.encode("utf-8"),
                                     method=method, headers=headers)
        with self._opener.open(req, timeout=self.timeout_s) as resp:
            raw = resp.read()
        return json.loads(raw) if raw else {}

    def check_access(self, expected_fields: Collection[str] = ()) -> list[tuple[str, str, str]]:
        """For `siem-with-llm check`: (OK | WARN | FAIL | SKIP, "login" | "search" | "write" | "ai mapping", detail).

        Writes nothing. The write test is the bulk update judgments use, sent to a document id that
        does not exist in an index that does: a role allowed to write gets "document missing", one
        that is not gets 403. Without any alert there is no such index to test against, and a bulk
        request to a missing index could create it, so the test is skipped then.

        With `expected_fields` (ai_field_paths), also checks that the alert indices map them.
        """
        later = ["search", "write"] if self.write_to_alert else ["write"]
        if self.write_to_alert and expected_fields:
            later.append("ai mapping")
        try:
            self._request("GET", "/_plugins/_security/authinfo", None)
        except Exception as exc:  # noqa: BLE001
            if isinstance(exc, urllib.error.HTTPError) and exc.code == 401:
                reason = "HTTP 401: wrong username or password"
            else:
                reason = _check_reason(exc)
            return [("FAIL", "login", reason), *[("SKIP", what, "login failed") for what in later]]
        out = [("OK", "login", "signed in")]
        if not self.write_to_alert:
            return out + [("SKIP", "write", f"not tested: it would write a document to {self.judgment_index}")]
        newest_alert_index, results = self._check_write()
        out += results
        if expected_fields:
            out.append(self._check_ai_mapping(expected_fields, newest_alert_index))
        return out

    def _check_ai_mapping(self, expected: Collection[str], current: str | None) -> tuple[str, str, str]:
        """Fields missing from an alert index's mapping cannot be written: the role may not add mappings.

        Only the index new alerts go to (`current`, where the newest alert is) stops judgments; older
        indices without new fields lose only the labels for their alerts, so they do not fail the check."""
        path = f"/{quote(self.index_pattern, safe=',*')}/_mapping/field/ai.*"
        try:
            answer = self._request("GET", path, None)
        except Exception as exc:  # noqa: BLE001
            return ("SKIP", "ai mapping", f"could not read the field mappings: {_check_reason(exc)}")
        indices = {name: set((body.get("mappings") or {}) if isinstance(body, dict) else ())
                   for name, body in answer.items()}
        if not indices:
            return ("SKIP", "ai mapping", f"no index matches {self.index_pattern} yet")
        lacking = {name: sorted(set(expected) - fields) for name, fields in indices.items()}
        lacking = {name: missing for name, missing in lacking.items() if missing}
        if not lacking:
            return ("OK", "ai mapping", f"every ai field is mapped in {_count(len(indices), 'index', 'indices')}")
        if current not in indices:  # no alert found: Wazuh's daily index names sort by day
            current = max(indices)
        unshipped = sorted({f for missing in lacking.values() for f in missing} - ai_field_paths(SHIPPED_PROB_KEYS))
        add = (f"; {', '.join(unshipped)} {'is' if len(unshipped) == 1 else 'are'} not in the shipped mapping: "
               "add them under ai in ai-mapping.json and ai-template.json first") if unshipped else ""
        apply = (f"as an admin, apply integrations/wazuh/ai-mapping.json to {self.index_pattern} and "
                 f"ai-template.json again{add}")
        if current in lacking:
            others = len(lacking) - 1
            also = (f"; {_count(others, 'other index', 'other indices')} also {'lacks' if others == 1 else 'lack'} "
                    "ai fields") if others else ""
            return ("FAIL", "ai mapping", f"{current} lacks {_shown(lacking[current])}{also}; {apply}; "
                                          "until then writes there fail with HTTP 403")
        oldest = min(lacking)
        return (_OLD_INDEX_UNMAPPED, "ai mapping",
                f"{current} maps every ai field, but {_count(len(lacking), 'older index', 'older indices')} "
                f"(e.g. {oldest}) lack {_shown(lacking[oldest])}: labels for alerts there fail with HTTP 403 "
                f"and are given up; to keep them, {apply}")

    def _check_write(self) -> tuple[str | None, list[tuple[str, str, str]]]:
        """(the newest alert's index, or None; results)."""
        try:
            answers = self._request("POST", "/_msearch", [
                {"index": self.index_pattern, "ignore_unavailable": True, "allow_no_indices": True},
                {"query": {"match_all": {}}, "size": 1, "_source": False,
                 "sort": [{"timestamp": {"order": "desc", "unmapped_type": "date"}}]}]).get("responses") or [None]
        except Exception as exc:  # noqa: BLE001
            return None, [("FAIL", "search", _check_reason(exc)), ("SKIP", "write", "search failed")]
        ans = answers[0] if isinstance(answers[0], dict) else {"error": None}
        if "error" in ans:
            reason = f"HTTP {ans.get('status') or '?'} {_reason(ans['error'])}".rstrip()
            return None, [("FAIL", "search", reason), ("SKIP", "write", "search failed")]
        hits = (ans.get("hits") or {}).get("hits") or []
        if not hits:
            return None, [("OK", "search", f"{self.index_pattern}: no alerts yet"),
                          ("SKIP", "write", f"no alert in {self.index_pattern} yet to test against; "
                                            "run check again after the first alert")]
        index = hits[0]["_index"]
        out = [("OK", "search", f"{self.index_pattern}: found alerts")]

        lines = [{"update": {"_index": index, "_id": f"siem-with-llm-check-{uuid.uuid4().hex}"}},
                 {"script": {"lang": "painless", "source": "ctx.op = 'noop'"}}]
        try:
            items = self._request("POST", "/_bulk?refresh=false", lines).get("items") or [None]
        except Exception as exc:  # noqa: BLE001
            return index, out + [("FAIL", "write", _check_reason(exc))]
        item = items[0].get("update", {}) if isinstance(items[0], dict) else {}
        status, err = item.get("status", 0), _reason(item.get("error"))
        if 200 <= status < 300 or (status == 404 and err.startswith("document_missing_exception")):
            return index, out + [("OK", "write", f"may update alerts in {index}")]
        return index, out + [("FAIL", "write", f"HTTP {status or '?'} {err}".rstrip())]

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
        with self._lock:
            left = list(self._queue) + self._in_flight
        if left and self._store is not None:
            log.info("%s: closed with %s not written yet; they are sent after the next start",
                     self.name, _what(left))
        elif left:
            log.warning("%s: closed with %s not written", self.name, _what(left))
