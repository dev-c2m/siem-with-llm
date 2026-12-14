"""Ingest API: events, feedback, judgment lookup and metrics.

ServiceApp.handle is independent of the HTTP server so it can be tested without sockets.
"""

from __future__ import annotations

import hmac
import json
import logging
import socket
import socketserver
from collections.abc import Callable, Mapping as MappingABC, Sequence
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

from .config import LOOPBACK_HOSTS
from .feedback import AmbiguousEventId, record_feedback, resolve_event_id
from .mapping import Mapping, normalize
from .metrics import Counters, render_prometheus
from .models import DEFAULT_VERDICT_LABELS, LABELS
from .modes import RuleModes
from .outputs import FeedbackTarget, output_record
from .store import Store

log = logging.getLogger(__name__)

JSON = "application/json; charset=utf-8"
PROM = "text/plain; version=0.0.4; charset=utf-8"

Response = tuple[int, str, bytes]


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _json(status: int, obj) -> Response:
    return status, JSON, json.dumps(obj, ensure_ascii=False).encode("utf-8")


class _BadRequest(Exception):
    pass


def _is_loopback_host(host: str | None) -> bool:
    if host is None:  # HTTP/1.0 clients may send no Host
        return True
    host = host.strip().lower()
    if host.startswith("["):
        name = host[1:host.find("]")] if "]" in host else host[1:]
    else:
        name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    return name in LOOPBACK_HOSTS


def _denied(access: str) -> Response | None:
    if access == "unauthorized":
        return _json(401, {"error": "unauthorized"})
    if access == "forbidden":
        return _json(403, {"error": "forbidden",
                           "detail": "this service has no ingest key, so it accepts only local requests without "
                                     "an Origin header; set an ingest key to accept other hosts or browsers"})
    return None


def _parse_body(body: bytes) -> list:
    """A JSON object or a list of them, always returned as a list."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise _BadRequest(f"not JSON: {type(e).__name__}") from e
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return data
    raise _BadRequest("body must be a JSON object or a list")


class ServiceApp:
    def __init__(self, store: Store, mappings: dict[str, Mapping], modes: RuleModes, counters: Counters,
                 api_key: str | None, max_body_bytes: int = 1_000_000, max_queue: int = 10000,
                 now: Callable[[], datetime] = _utcnow,
                 verdict_labels: dict[str, str] = DEFAULT_VERDICT_LABELS, monitor=None,
                 feedback_targets: Sequence[FeedbackTarget] = ()):
        self.store = store
        self.mappings = mappings
        self.modes = modes
        self.counters = counters
        self.api_key = api_key
        self.max_body_bytes = max_body_bytes
        self.max_queue = max_queue
        self.now = now
        self.verdict_labels = verdict_labels
        # problems() -> list[str], gauges() -> dict, optionally counters() -> dict; see service.ServiceMonitor
        self.monitor = monitor
        self.feedback_targets = feedback_targets  # indexer outputs that write labels into the alerts

    def access(self, headers: MappingABC[str, str]) -> str:
        """Returns "ok", "unauthorized" (missing or wrong key) or "forbidden" (browser request to a keyless service)."""
        headers = {k.lower(): v for k, v in headers.items()}
        if not self.api_key:
            # Without a key only local tools may call: a web page open in a browser on this machine sends
            # an Origin, and a DNS-rebinding page sends its own Host name.
            if "origin" in headers or not _is_loopback_host(headers.get("host")):
                return "forbidden"
            return "ok"
        given = headers.get("x-api-key")
        auth = headers.get("authorization", "")
        if given is None and auth[:7].lower() == "bearer ":
            given = auth[7:].strip()
        if not given or not hmac.compare_digest(given.encode("utf-8"), self.api_key.encode("utf-8")):
            return "unauthorized"
        return "ok"

    def handle(self, method: str, path: str, headers: MappingABC[str, str], body: bytes) -> Response:
        try:
            return self._handle(method.upper(), path, {k.lower(): v for k, v in headers.items()}, body)
        except _BadRequest as e:
            return _json(400, {"error": str(e)})
        except Exception:  # noqa: BLE001 - no error may stop the server
            log.exception("request failed: %s %s", method, path.split("?", 1)[0])
            return _json(500, {"error": "internal error"})

    def _handle(self, method: str, path: str, headers: dict[str, str], body: bytes) -> Response:
        parts = [unquote(p) for p in path.split("?", 1)[0].strip("/").split("/")]

        if parts == ["healthz"]:
            if method != "GET":
                return _json(405, {"error": "method not allowed"})
            return self._health()

        denied = _denied(self.access(headers))
        if denied:
            return denied
        if len(body) > self.max_body_bytes:
            return _json(413, {"error": "body too large"})

        if len(parts) == 3 and parts[:2] == ["v1", "events"]:
            return self._events(parts[2], body) if method == "POST" else _json(405, {"error": "method not allowed"})
        if parts == ["v1", "feedback"]:
            return self._feedback(body) if method == "POST" else _json(405, {"error": "method not allowed"})
        if len(parts) == 4 and parts[:2] == ["v1", "judgments"]:
            if method != "GET":
                return _json(405, {"error": "method not allowed"})
            rec = self.store.get_judgment(parts[2], parts[3])
            return _json(200, output_record(rec, self.verdict_labels)) if rec else _json(404, {"error": "not found"})
        if parts == ["metrics"]:
            if method != "GET":
                return _json(405, {"error": "method not allowed"})
            gauges = dict(self.monitor.gauges()) if self.monitor else {}
            oldest = self.store.oldest_pending_received_at()
            gauges["siem_with_llm_queue_oldest_seconds"] = (
                round((self.now() - oldest).total_seconds(), 3) if oldest else 0)
            extra = getattr(self.monitor, "counters", None)
            text = render_prometheus(self.counters, self.store.pending_count(), gauges, extra() if extra else None)
            return 200, PROM, text.encode("utf-8")
        return _json(404, {"error": "not found"})

    def _health(self) -> Response:
        """Anyone may call this, so problems are short fixed phrases: no addresses or error text."""
        try:
            problems = list(self.monitor.problems()) if self.monitor else []
            pending = self.store.pending_count()
            if pending >= self.max_queue:
                problems.append("queue full")  # new events get 503; the Wazuh integration spools them
        except Exception:  # noqa: BLE001 - a broken check is itself a problem
            log.exception("health check failed")
            return _json(503, {"status": "degraded", "problems": ["health check failed"]})
        if problems:
            return _json(503, {"status": "degraded", "problems": problems, "pending": pending})
        return _json(200, {"status": "ok", "pending": pending})

    def _events(self, source: str, body: bytes) -> Response:
        mapping = self.mappings.get(source)
        if mapping is None:
            return _json(404, {"error": f"unknown source: {source}"})
        items = _parse_body(body)
        if self.store.pending_count() >= self.max_queue:
            self.counters.add("queue_full", len(items))
            return _json(503, {"error": "queue full"})
        accepted = duplicates = 0
        rejected: list[dict] = []
        received_at = self.now()
        for i, raw in enumerate(items):
            if not isinstance(raw, dict):
                rejected.append({"index": i, "error": "not a JSON object"})
                continue
            try:
                alert = normalize(raw, mapping)
            except (ValueError, TypeError) as e:
                rejected.append({"index": i, "error": str(e)})
                continue
            try:
                alert.event_id.encode("utf-8")
                alert.rule_id.encode("utf-8")
            except UnicodeEncodeError:
                rejected.append({"index": i, "error": "invalid unicode (lone surrogate) in event_id or rule_id"})
                continue
            if self.store.enqueue(source, alert.event_id, alert.rule_id, raw, received_at,
                                  src_ip=alert.src_ip, alert_ts=alert.timestamp, level=alert.level):
                accepted += 1
            else:
                duplicates += 1
        self.counters.add("accepted", accepted)
        self.counters.add("duplicates", duplicates)
        self.counters.add("ingest_rejected", len(rejected))
        out = {"accepted": accepted, "duplicates": duplicates, "rejected": rejected}
        return _json(400 if items and len(rejected) == len(items) else 202, out)

    def _feedback(self, body: bytes) -> Response:
        items = _parse_body(body)
        checked: list[tuple[str, str, str, str | None]] = []
        for i, it in enumerate(items):
            if not isinstance(it, dict):
                return _json(400, {"error": "not a JSON object", "index": i})
            source, event_id, label, analyst = it.get("source"), it.get("event_id"), it.get("label"), it.get("analyst")
            if not isinstance(source, str) or not source or not isinstance(event_id, str) or not event_id:
                return _json(400, {"error": "source and event_id must be non-empty strings", "index": i})
            if label not in LABELS:
                return _json(400, {"error": f"label must be one of: {', '.join(LABELS)}", "index": i})
            if analyst is not None and not isinstance(analyst, str):
                return _json(400, {"error": "analyst must be a string", "index": i})
            try:
                event_id = resolve_event_id(self.store, source, event_id)
            except AmbiguousEventId as e:
                return _json(400, {"error": str(e), "index": i})
            checked.append((source, event_id, label, analyst))

        now = self.now()
        missed = 0
        demoted: list[str] = []
        for source, event_id, label, analyst in checked:
            r = record_feedback(self.store, self.modes, source, event_id, label, analyst, now, self.feedback_targets)
            missed += r.missed_tp
            if r.demoted:
                rec = self.store.get_judgment(source, event_id)
                demoted.append(f"{source}:{rec.rule_id if rec else '?'}")
        return _json(200, {"recorded": len(checked), "missed_tp": missed, "demoted": demoted})


class _HTTPServer(ThreadingHTTPServer):
    # On Windows, SO_REUSEADDR lets another local process bind the same port, and without
    # SO_EXCLUSIVEADDRUSE a process binding 127.0.0.1 takes the requests of a server bound to 0.0.0.0.
    # The two options cannot be combined. Elsewhere SO_REUSEADDR only lets a restart bind past TIME_WAIT.
    allow_reuse_address = not hasattr(socket, "SO_EXCLUSIVEADDRUSE")

    def server_bind(self) -> None:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        # HTTPServer.server_bind looks up the listen address's name (socket.getfqdn): a reverse DNS query
        # for a LAN address, or a lookup of this machine's name for 0.0.0.0. Nothing uses that name.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def make_http_server(app: ServiceApp, host: str, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30  # a slow client cannot hold a thread for long

        def _serve(self) -> None:
            length_header = self.headers.get("Content-Length")
            try:
                length = int(length_header) if length_header else 0
                if length < 0:
                    raise ValueError
            except ValueError:
                self._send(*_json(400, {"error": "invalid Content-Length"}), close=True)
                return
            denied = None
            if self.path.split("?", 1)[0].strip("/") != "healthz":
                denied = _denied(app.access(dict(self.headers.items())))
            if denied:
                self._send(*denied, close=True)  # before reading the body
                return
            if length > app.max_body_bytes:
                self._send(*_json(413, {"error": "body too large"}), close=True)  # the body is never read
                return
            body = self.rfile.read(length) if length else b""
            self._send(*app.handle(self.command, self.path, dict(self.headers.items()), body))

        def _send(self, status: int, ctype: str, payload: bytes, close: bool = False) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            if close:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            self.wfile.write(payload)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _serve

        def log_message(self, format, *args):  # noqa: A002 - no request log
            pass

    srv = _HTTPServer((host, port), Handler)
    srv.daemon_threads = True
    return srv
