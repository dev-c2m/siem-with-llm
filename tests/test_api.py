import http.client
import json
import socket
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from siem_with_llm.api import ServiceApp, make_http_server
from siem_with_llm.mapping import load_mapping
from siem_with_llm.metrics import Counters
from siem_with_llm.modes import PromotionConfig, RuleModes
from siem_with_llm.store import JudgmentRecord, Store

ROOT = Path(__file__).parents[1]
T0 = datetime(2026, 11, 18, tzinfo=timezone.utc)
KEY = "test-ingest-key-0123456789"


def make(tmp_path, **kw):
    s = Store(tmp_path / "s.db")
    m = RuleModes(s, PromotionConfig(min_samples=1))
    app = ServiceApp(s, {"generic": load_mapping(ROOT / "mappings" / "generic.yaml")}, m, Counters(), KEY,
                     now=lambda: T0, **kw)
    return app, s, m


def call(app, method, path, body=None, key=KEY, header="Authorization"):
    headers = {}
    if key:
        headers[header] = f"Bearer {key}" if header == "Authorization" else key
    raw = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else b"")
    status, ctype, out = app.handle(method, path, headers, raw)
    return status, (json.loads(out) if ctype.startswith("application/json") else out.decode())


EV = {"id": "e1", "rule_id": "31103", "src_ip": "203.0.113.5"}


def test_healthz_and_auth(tmp_path):
    app, _, _ = make(tmp_path)
    assert call(app, "GET", "/healthz", key=None) == (200, {"status": "ok", "pending": 0})
    assert call(app, "POST", "/v1/events/generic", EV, key=None)[0] == 401
    assert call(app, "POST", "/v1/events/generic", EV, key="wrong")[0] == 401
    assert call(app, "POST", "/v1/events/generic", EV, header="X-API-Key")[0] == 202


def test_events_accepts_object_list_and_duplicates(tmp_path):
    app, s, _ = make(tmp_path)
    assert call(app, "POST", "/v1/events/generic", EV)[1] == {"accepted": 1, "duplicates": 0, "rejected": []}
    st, out = call(app, "POST", "/v1/events/generic", [EV, dict(EV, id="e2"), {"id": "e3"}])
    assert st == 202 and (out["accepted"], out["duplicates"]) == (1, 1)
    assert out["rejected"][0]["index"] == 2 and "rule_id" in out["rejected"][0]["error"]
    assert s.pending_count() == 2 and app.counters.duplicates == 1


def test_bad_requests(tmp_path):
    app, s, _ = make(tmp_path, max_body_bytes=200)
    assert call(app, "POST", "/v1/events/unknown", EV)[0] == 404
    assert call(app, "POST", "/v1/events/generic", b"not json")[0] == 400
    assert call(app, "POST", "/v1/events/generic", b'"just a string"')[0] == 400
    assert call(app, "POST", "/v1/events/generic", [{"id": "x"}])[0] == 400
    assert call(app, "POST", "/v1/events/generic", b"x" * 201)[0] == 413
    assert call(app, "GET", "/v1/events/generic")[0] == 405 and call(app, "GET", "/nope")[0] == 404
    assert s.pending_count() == 0


def test_queue_full(tmp_path):
    app, s, _ = make(tmp_path, max_queue=1)
    call(app, "POST", "/v1/events/generic", EV)
    st, out = call(app, "POST", "/v1/events/generic", [dict(EV, id="e2"), dict(EV, id="e3")])
    assert st == 503 and out == {"error": "queue full"} and app.counters.queue_full == 2


def test_queue_full_is_counted_apart_from_bad_events(tmp_path):
    app, s, _ = make(tmp_path, max_queue=1)
    call(app, "POST", "/v1/events/generic", EV)
    st, _ = call(app, "POST", "/v1/events/generic", [dict(EV, id="e2"), {"id": "bad"}])
    assert st == 503 and app.counters.queue_full == 2 and app.counters.ingest_rejected == 0


def test_healthz_reports_queue_full(tmp_path):
    app, _, _ = make(tmp_path, max_queue=1)
    call(app, "POST", "/v1/events/generic", EV)
    st, out = call(app, "GET", "/healthz", key=None)
    assert st == 503 and out["problems"] == ["queue full"]


def test_metrics_queue_oldest_seconds(tmp_path):
    app, s, _ = make(tmp_path)
    s.enqueue("generic", "old", "1", {}, T0 - timedelta(seconds=90))
    s.enqueue("generic", "new", "1", {}, T0 - timedelta(seconds=5))
    assert "siem_with_llm_queue_oldest_seconds 90.0" in call(app, "GET", "/metrics")[1]


def test_metrics_queue_oldest_is_zero_when_empty(tmp_path):
    app, _, _ = make(tmp_path)
    assert "siem_with_llm_queue_oldest_seconds 0" in call(app, "GET", "/metrics")[1]


def test_feedback_and_judgment_lookup(tmp_path):
    app, s, m = make(tmp_path)
    m.set_mode("generic", "1", "auto_close", "analyst1", T0, force=True, reason="test")
    s.save_judgment(JudgmentRecord("generic", "a/1", "1", "fp", 0.99, "auto_close", 0, "auto_close", {}, "fake", 1.0, T0))
    assert call(app, "POST", "/v1/feedback", [{"source": "generic", "event_id": "a/1", "label": "bad"}])[0] == 400
    st, out = call(app, "POST", "/v1/feedback", {"source": "generic", "event_id": "a/1", "label": "tp_success"})
    assert st == 200 and out == {"recorded": 1, "missed_tp": 1, "demoted": ["generic:1"]}
    st, rec = call(app, "GET", "/v1/judgments/generic/a%2F1")
    assert st == 200 and rec["verdict"] == "fp" and call(app, "GET", "/v1/judgments/generic/none")[0] == 404
    st, text = call(app, "GET", "/metrics")
    assert st == 200 and "siem_with_llm_queue_pending 0" in text


def test_feedback_is_queued_for_the_indexer(tmp_path):
    from siem_with_llm.outputs import FeedbackTarget
    app, s, _ = make(tmp_path, feedback_targets=[FeedbackTarget("wazuh_indexer:a:9200", None)])
    st, out = call(app, "POST", "/v1/feedback",
                   {"source": "generic", "event_id": "e1", "label": "fp", "analyst": "analyst1"})
    assert st == 200 and out == {"recorded": 1, "missed_tp": 0, "demoted": []}
    [(_, rec, _, kind)] = s.outbox_load("wazuh_indexer:a:9200", 10)
    assert kind == "feedback" and rec["feedback"] == {"label": "fp", "at": "2026-11-18T00:00:00Z"}
    assert "analyst1" not in json.dumps(rec)


def test_judgment_lookup_has_the_feedback_key(tmp_path):
    app, s, _ = make(tmp_path)
    s.save_judgment(JudgmentRecord("generic", "a/1", "1", "fp", 0.99, "none", 0, "observe", {}, "fake", 1.0, T0))
    assert call(app, "GET", "/v1/judgments/generic/a%2F1")[1]["feedback_key"] == "generic:a/1"


def test_judgment_lookup_says_why(tmp_path):
    app, s, _ = make(tmp_path)
    s.save_judgment(JudgmentRecord("generic", "new", "1", "fp", 0.99, "none", 0, "observe", {}, "fake", 1.0, T0,
                                   policy_rule="not_attack", reason="attack 0.01 < 0.50 -> fp"))
    s.save_judgment(JudgmentRecord("generic", "old", "1", "fp", 0.99, "none", 0, "observe", {}, "fake", 1.0, T0))
    rec = call(app, "GET", "/v1/judgments/generic/new")[1]
    assert (rec["policy_rule"], rec["reason"]) == ("not_attack", "attack 0.01 < 0.50 -> fp")
    rec = call(app, "GET", "/v1/judgments/generic/old")[1]
    assert rec["policy_rule"] is None and rec["reason"] is None


def test_unauthorized_body_is_never_read(tmp_path):
    app, _, _ = make(tmp_path)
    srv = make_http_server(app, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with socket.create_connection(srv.server_address[:2], timeout=3) as c:
            c.sendall(b"POST /v1/events/generic HTTP/1.1\r\nHost: x\r\nContent-Length: 500000\r\n\r\n")
            assert c.recv(4096).startswith(b"HTTP/1.1 401")
    finally:
        srv.shutdown()
        srv.server_close()


def test_another_socket_cannot_take_the_port(tmp_path):
    app, _, _ = make(tmp_path)
    srv = make_http_server(app, "127.0.0.1", 0)
    try:
        with socket.socket() as intruder, pytest.raises(OSError):
            intruder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            intruder.bind(srv.server_address[:2])
    finally:
        srv.server_close()


@pytest.mark.skipif(not hasattr(socket, "SO_EXCLUSIVEADDRUSE"), reason="Windows only")
def test_windows_port_is_exclusive(tmp_path):
    # Without it a process binding 127.0.0.1 on the port takes the requests of a server bound to 0.0.0.0.
    app, _, _ = make(tmp_path)
    srv = make_http_server(app, "127.0.0.1", 0)
    try:
        assert srv.socket.getsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE) == 1
        assert srv.socket.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) == 0
    finally:
        srv.server_close()


def test_restart_binds_the_same_port_after_closed_connections(tmp_path):
    # The server closes these connections first, so they wait in TIME_WAIT on its side.
    app, _, _ = make(tmp_path)
    srv = make_http_server(app, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    addr = srv.server_address[:2]
    try:
        for _ in range(3):
            with socket.create_connection(addr, timeout=3) as c:
                c.sendall(b"POST /v1/events/generic HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\n")
                while c.recv(4096):
                    pass
    finally:
        srv.shutdown()
        srv.server_close()
    again = make_http_server(app, *addr)
    again.server_close()


def test_real_socket_and_500(tmp_path):
    app, s, _ = make(tmp_path)
    srv = make_http_server(app, "127.0.0.1", 0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(base + "/v1/events/generic", data=json.dumps(EV).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json"})
    assert opener.open(req, timeout=5).status == 202

    def boom(*a, **k):
        raise RuntimeError("boom")

    s.enqueue = boom
    req2 = urllib.request.Request(base + "/v1/events/generic", data=json.dumps(dict(EV, id="z")).encode(),
                                  method="POST", headers={"Authorization": f"Bearer {KEY}"})
    try:
        opener.open(req2, timeout=5)
        assert False
    except urllib.error.HTTPError as e:
        assert e.code == 500
    assert opener.open(base + "/healthz", timeout=5).status == 200
    srv.shutdown()
    srv.server_close()


def test_lone_surrogate_does_not_break_batch(tmp_path):
    app, s, _ = make(tmp_path)
    body = (rb'[{"id": "e1", "rule_id": "1", "url": "/a\ud800"}, {"id": "e2\ud800", "rule_id": "1"},'
            b' {"id": "e3", "rule_id": "1"}]')
    st, out = call(app, "POST", "/v1/events/generic", body)
    assert st == 202 and out["accepted"] == 2 and [r["index"] for r in out["rejected"]] == [1]
    assert s.raw_of("generic", "e1")["url"] == "/a\ud800"


def make_keyless(tmp_path):
    s = Store(tmp_path / "s.db")
    return ServiceApp(s, {"generic": load_mapping(ROOT / "mappings" / "generic.yaml")},
                      RuleModes(s, PromotionConfig(min_samples=1)), Counters(), None, now=lambda: T0)


def test_keyless_service_rejects_browser_origin(tmp_path):
    app = make_keyless(tmp_path)
    status, _, body = app.handle("POST", "/v1/events/generic",
                                 {"Host": "127.0.0.1:8787", "Origin": "https://attacker.example"},
                                 json.dumps(EV).encode())
    assert status == 403 and app.store.pending_count() == 0
    assert "ingest key" in json.loads(body)["detail"]


@pytest.mark.parametrize("host", ["attacker.example", "attacker.example:8787", "192.0.2.10:8787"])
def test_keyless_service_rejects_foreign_host(tmp_path, host):
    app = make_keyless(tmp_path)
    assert app.handle("GET", "/v1/judgments/generic/e1", {"Host": host}, b"")[0] == 403
    assert app.handle("GET", "/metrics", {"Host": host}, b"")[0] == 403


@pytest.mark.parametrize("host", ["127.0.0.1:8787", "localhost:8787", "[::1]:8787", "localhost", "LOCALHOST", None])
def test_keyless_service_accepts_loopback_without_origin(tmp_path, host):
    app = make_keyless(tmp_path)
    headers = {} if host is None else {"Host": host}
    assert app.handle("POST", "/v1/events/generic", headers, json.dumps(EV).encode())[0] == 202


def test_keyed_service_ignores_origin_and_host(tmp_path):
    app, _, _ = make(tmp_path)
    status, _, _ = app.handle("POST", "/v1/events/generic", {
        "Host": "siem.example", "Origin": "https://siem.example", "Authorization": f"Bearer {KEY}"},
        json.dumps(EV).encode())
    assert status == 202


def test_keyless_forbidden_over_a_socket_before_the_body(tmp_path):
    app = make_keyless(tmp_path)
    srv = make_http_server(app, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
        conn.request("POST", "/v1/events/generic", body=json.dumps(EV), headers={"Origin": "https://attacker.example"})
        assert conn.getresponse().status == 403
    finally:
        srv.shutdown()
        srv.server_close()
    assert app.store.pending_count() == 0


def test_ambiguous_feedback_is_400_and_saves_nothing(tmp_path):
    app, s, _ = make(tmp_path)
    for node in ("node-1", "node-2"):
        s.save_judgment(JudgmentRecord("generic", f"1794.5@{node}", "1", "fp", 0.99, "none", 0, "observe", {},
                                       "fake", 1.0, T0))
    st, out = call(app, "POST", "/v1/feedback", [{"source": "generic", "event_id": "1794.5@node-1", "label": "fp"},
                                                 {"source": "generic", "event_id": "1794.5", "label": "fp"}])
    assert st == 400 and out["index"] == 1 and "1794.5@node-2" in out["error"]
    assert s.feedback_count() == 0


class Monitor:
    def __init__(self, problems=(), gauges=None):
        self._problems, self._gauges = list(problems), gauges or {}

    def problems(self):
        return self._problems

    def gauges(self):
        return self._gauges


def test_healthz_is_503_with_the_problems(tmp_path):
    app, _, _ = make(tmp_path, monitor=Monitor(["llm server not answering"]))
    assert call(app, "GET", "/healthz", key=None) == (
        503, {"status": "degraded", "problems": ["llm server not answering"], "pending": 0})
    (tmp_path / "ok").mkdir()
    app, _, _ = make(tmp_path / "ok", monitor=Monitor())
    assert call(app, "GET", "/healthz", key=None) == (200, {"status": "ok", "pending": 0})


def test_healthz_is_503_when_a_check_breaks(tmp_path):
    class Broken(Monitor):
        def problems(self):
            raise RuntimeError("secret detail")

    app, _, _ = make(tmp_path, monitor=Broken())
    st, out = call(app, "GET", "/healthz", key=None)
    assert st == 503 and out["problems"] == ["health check failed"] and "secret" not in json.dumps(out)


def test_metrics_include_monitor_gauges(tmp_path):
    gauges = {"siem_with_llm_llm_up": 0, "siem_with_llm_worker_last_pass_seconds": 1.5}
    app, _, _ = make(tmp_path, monitor=Monitor(gauges=gauges))
    st, text = call(app, "GET", "/metrics")
    assert "siem_with_llm_llm_up 0" in text and "siem_with_llm_worker_last_pass_seconds 1.5" in text


def test_ingest_stores_src_ip_and_alert_time(tmp_path):
    app, s, _ = make(tmp_path)
    call(app, "POST", "/v1/events/generic", dict(EV, timestamp="2026-11-18T00:00:00+09:00"))
    assert s.src_alert_count("203.0.113.5", datetime(2026, 11, 17, 15, 0, tzinfo=timezone.utc), 1) == 1


def test_ingest_accepts_an_alert_time_out_of_range(tmp_path):
    app, s, _ = make(tmp_path)
    st, out = call(app, "POST", "/v1/events/generic",
                   [dict(EV, id="far", timestamp="0001-01-01T00:00:00+09:00"), dict(EV, id="ok")])
    assert st == 202 and out["accepted"] == 2


def _queued_level(s, event_id):
    return s._query("SELECT level FROM events WHERE event_id = ?", (event_id,))[0][0]


def test_level_is_queued(tmp_path):
    app, s, _ = make(tmp_path)
    call(app, "POST", "/v1/events/generic", [dict(EV, level=12), dict(EV, id="e2", level="7.0"), dict(EV, id="e3")])
    assert [_queued_level(s, e) for e in ("e1", "e2", "e3")] == [12, 7, None]


def test_out_of_range_level_is_queued_as_unknown(tmp_path):
    app, s, _ = make(tmp_path)
    st, out = call(app, "POST", "/v1/events/generic", dict(EV, level=1e30))
    assert st == 202 and out["accepted"] == 1
    assert _queued_level(s, "e1") is None


def test_http_server_does_not_look_up_its_own_name(tmp_path, monkeypatch):
    def lookup(*args):
        raise AssertionError(f"name lookup: {args}")

    for name in ("getfqdn", "gethostbyaddr", "getnameinfo"):
        monkeypatch.setattr(socket, name, lookup)
    app, _, _ = make(tmp_path)
    srv = make_http_server(app, "127.0.0.1", 0)
    srv.server_close()
    assert (srv.server_name, srv.server_port) == srv.server_address[:2]
