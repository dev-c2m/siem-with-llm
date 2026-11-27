import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from siem_with_llm.outputs import ai_fields
from siem_with_llm.wazuh_indexer import WazuhIndexerSink, target_indices

REC = {"event_id": "1793610025.112971", "source": "wazuh", "rule_id": "31103", "verdict": "tp_failed",
       "confidence": 0.98, "ai_action": "none", "risk_score": 50, "mode": "observe",
       "probs": {"attack": 0.98, "success": 0.01, "benign": 0.0}, "model": "m", "judged_at": "2026-11-18T00:00:00Z"}


class FakeIndexer:
    """Minimal OpenSearch stand-in: records requests, answers with queued statuses and update counts."""

    def __init__(self):
        self.requests = []
        self.status = []
        self.updated = []
        self.errors = []  # response bodies for non-2xx answers
        me = self

        class Handler(BaseHTTPRequestHandler):
            def _any(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                me.requests.append({"method": self.command, "path": self.path, "headers": dict(self.headers.items()),
                                    "json": json.loads(body) if body else None})
                status = me.status.pop(0) if me.status else 200
                out = json.dumps({"updated": me.updated.pop(0) if me.updated else 1, "result": "created"}).encode()
                if status >= 300 and me.errors:
                    out = json.dumps(me.errors.pop(0)).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            do_POST = do_PUT = _any

            def log_message(self, *args):
                pass

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


@pytest.fixture
def indexer():
    ix = FakeIndexer()
    yield ix
    ix.srv.shutdown()
    ix.srv.server_close()


@pytest.fixture
def clock():
    return Clock()


def sink(ix, clock=None, password="pw", **kw):
    return WazuhIndexerSink(ix.url, "svc", password, clock=clock or Clock(), start_thread=False, **kw)


def test_ai_fields_drop_identity_keys():
    assert set(ai_fields(dict(REC, alert_time="2026-11-17T15:30:00Z"))) == {
        "verdict", "confidence", "ai_action", "risk_score", "mode", "probs", "model", "judged_at"}


def test_updates_alert_with_ai_only(indexer):
    s = sink(indexer)
    s.write(REC)
    assert s.process_due() == 1
    r = indexer.requests[0]
    assert r["method"] == "POST" and r["path"].startswith("/wazuh-alerts-4.x-*/_update_by_query?conflicts=proceed")
    assert r["json"]["query"] == {"term": {"id": "1793610025.112971"}}
    assert r["json"]["script"]["source"] == "ctx._source.ai = params.ai"
    assert r["json"]["script"]["params"]["ai"] == ai_fields(REC)
    assert r["headers"]["Authorization"].startswith("Basic ")
    assert s.name == f"wazuh_indexer:127.0.0.1:{indexer.srv.server_address[1]}"


def test_retries_until_indexed(indexer, clock):
    indexer.updated = [0, 0, 1]
    s = sink(indexer, clock=clock)
    s.write(REC)
    assert s.process_due() == 0
    clock.advance(1.9)
    assert s.process_due() == 0 and len(indexer.requests) == 1
    clock.advance(0.2)
    assert s.process_due() == 0 and len(indexer.requests) == 2
    clock.advance(5.0)
    assert s.process_due() == 1 and len(indexer.requests) == 3 and s.pending == 0


def test_gives_up_after_max_wait(indexer, clock, caplog):
    caplog.set_level(logging.WARNING)
    indexer.updated = [0] * 100
    s = sink(indexer, clock=clock, max_wait_s=30)
    s.write(REC)
    for _ in range(20):
        s.process_due()
        clock.advance(10)
    assert "gave up" in caplog.text and "1793610025.112971" in caplog.text and s.pending == 0


def test_auth_failure_is_retried_without_leaking_secret(indexer, clock, caplog):
    caplog.set_level(logging.DEBUG)
    indexer.status = [401, 200]
    fake = "-".join(["s3cret", "value"])
    s = sink(indexer, clock, fake)
    s.write(REC)
    assert s.process_due() == 0
    clock.advance(2.1)
    assert s.process_due() == 1
    assert "s3cret" not in caplog.text and "Basic" not in caplog.text and "401" in caplog.text


def test_connection_failure_is_retried(clock, caplog):
    s = WazuhIndexerSink("http://127.0.0.1:9", "svc", "pw", clock=clock, start_thread=False, timeout_s=1)
    s.write(REC)
    assert s.process_due() == 0 and s.pending == 1


def test_separate_index_mode(indexer):
    s = sink(indexer, write_to_alert=False)
    s.write(REC)
    assert s.process_due() == 1
    r = indexer.requests[0]
    # source in the id: two sources may use the same event id
    assert r["method"] == "PUT" and r["path"] == "/siem-with-llm-judgments/_doc/wazuh%3A1793610025.112971"
    assert r["json"]["ai"] == ai_fields(REC) and r["json"]["event_id"] == REC["event_id"]


def test_queue_is_bounded(indexer, caplog):
    caplog.set_level(logging.WARNING)
    s = sink(indexer, max_pending=3)
    for i in range(5):
        s.write(dict(REC, event_id=f"e{i}"))
    assert s.pending == 3 and "dropped" in caplog.text


def test_background_thread_delivers(indexer):
    s = WazuhIndexerSink(indexer.url, "svc", "pw", poll_s=0.05)
    s.write(REC)
    for _ in range(100):
        if indexer.requests:
            break
        threading.Event().wait(0.02)
    s.close()
    assert len(indexer.requests) == 1


def test_tls_context_accepts_wazuh_default_ca():
    import ssl

    from siem_with_llm.wazuh_indexer import indexer_ssl_context
    ctx = indexer_ssl_context(None, verify_hostname=True)
    # Wazuh's generated root CA has no keyUsage extension, which X509 strict mode (Python 3.13+) rejects.
    assert not ctx.verify_flags & getattr(ssl, "VERIFY_X509_STRICT", 0)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    loose = indexer_ssl_context(None, verify_hostname=False)
    assert loose.verify_mode == ssl.CERT_REQUIRED and not loose.check_hostname


def test_error_reason_is_logged(indexer, clock, caplog):
    caplog.set_level(logging.WARNING)
    indexer.status = [403]
    indexer.errors = [{"error": {"root_cause": [{"type": "security_exception",
                                                 "reason": "no permissions for [indices:data/write/bulk]"}],
                                 "type": "security_exception", "reason": "outer"}, "status": 403}]
    s = sink(indexer, clock=clock)
    s.write(REC)
    s.process_due()
    assert "HTTP 403" in caplog.text and "security_exception" in caplog.text
    assert "indices:data/write/bulk" in caplog.text and "outer" not in caplog.text


def test_update_by_query_failure_reason_is_logged(indexer, clock, caplog):
    # _update_by_query reports per-document failures in "failures", with the failure's status code.
    caplog.set_level(logging.WARNING)
    indexer.status = [403]
    indexer.errors = [{"took": 3, "updated": 0, "failures": [
        {"index": "wazuh-alerts-4.x-2026.11.18", "id": "x", "status": 403,
         "cause": {"type": "security_exception", "reason": "no permissions for [indices:data/write/index]"}}]}]
    s = sink(indexer, clock=clock)
    s.write(REC)
    s.process_due()
    assert "security_exception" in caplog.text and "indices:data/write/index" in caplog.text


def test_unexpected_error_keeps_the_pass_queued(indexer, clock):
    import http.client
    s = sink(indexer, clock=clock)
    for i in range(3):
        s.write(dict(REC, event_id=f"e{i}"))
    calls = []

    def cut_short(method, path, body):
        calls.append(path)
        raise http.client.IncompleteRead(b"{")  # indexer restarted mid-response

    s._request = cut_short
    assert s.process_due() == 0 and s.pending == 3 and len(calls) == 1


def test_bad_record_does_not_lose_the_others(indexer, clock):
    s = sink(indexer, clock=clock)
    s.write(dict(REC, event_id="bad"))
    s.write(REC)
    real = s._send

    def send(record, age_s=0.0):
        if record["event_id"] == "bad":
            raise TypeError("unexpected value")
        real(record, age_s)

    s._send = send
    assert s.process_due() == 1 and s.pending == 1


def test_indexer_wide_failure_pauses_and_logs_once(indexer, clock, caplog):
    caplog.set_level(logging.DEBUG)
    indexer.status = [401] * 3
    s = sink(indexer, clock=clock)
    for i in range(5):
        s.write(dict(REC, event_id=f"e{i}"))
    assert s.process_due() == 0 and len(indexer.requests) == 1 and s.pending == 5
    clock.advance(1.0)
    assert s.process_due() == 0 and len(indexer.requests) == 1  # paused
    clock.advance(1.1)
    s.process_due()
    assert len(indexer.requests) == 2
    clock.advance(5.1)
    s.process_due()
    assert len(indexer.requests) == 3
    assert caplog.text.count("indexer failing") == 1 and "HTTP 401" in caplog.text
    clock.advance(10.1)
    assert s.process_due() == 5 and s.pending == 0 and "indexer reachable again" in caplog.text


def test_unreachable_indexer_costs_one_timeout_per_pass(clock):
    s = WazuhIndexerSink("http://127.0.0.1:9", "svc", "pw", clock=clock, start_thread=False, timeout_s=1)
    calls = []
    real = s._request

    def counted(*args):
        calls.append(1)
        return real(*args)

    s._request = counted
    for i in range(4):
        s.write(dict(REC, event_id=f"e{i}"))
    s.process_due()
    assert len(calls) == 1 and s.pending == 4


def test_give_ups_are_one_line(indexer, clock, caplog):
    caplog.set_level(logging.WARNING)
    indexer.updated = [0] * 100
    s = sink(indexer, clock=clock, max_wait_s=30)
    for i in range(5):
        s.write(dict(REC, event_id=f"e{i}"))
    for _ in range(10):
        s.process_due()
        clock.advance(10)
    assert s.pending == 0 and caplog.text.count("gave up") == 1 and "5 judgments" in caplog.text


def test_only_configured_sources_are_written(indexer):
    s = sink(indexer, sources={"wazuh"})
    s.write(dict(REC, source="generic"))
    s.write(REC)
    assert s.pending == 1 and s.process_due() == 1 and len(indexer.requests) == 1


def test_day_indices_use_utc_and_previous_day():
    # an alert at 00:30 +09:00 is 15:30 UTC the day before
    assert target_indices("wazuh-alerts-4.x-*", "2026-11-17T15:30:00Z") == \
        "wazuh-alerts-4.x-2026.11.17,wazuh-alerts-4.x-2026.11.16"
    assert target_indices("wazuh-alerts-4.x-*", "2026-03-01T00:10:00Z") == \
        "wazuh-alerts-4.x-2026.03.01,wazuh-alerts-4.x-2026.02.28"


@pytest.mark.parametrize("pattern, alert_time", [
    ("wazuh-alerts-4.x-*", None), ("wazuh-alerts-4.x-*", "not a time"), ("my-alerts", "2026-11-17T15:30:00Z"),
    ("a-*,b-*", "2026-11-17T15:30:00Z"),
])
def test_no_alert_time_or_no_wildcard_uses_the_pattern(pattern, alert_time):
    assert target_indices(pattern, alert_time) == pattern


def test_update_targets_day_indices_and_ignores_missing_ones(indexer):
    s = sink(indexer)
    s.write(dict(REC, alert_time="2026-11-17T15:30:00Z"))
    assert s.process_due() == 1
    req = indexer.requests[0]
    assert req["path"].startswith("/wazuh-alerts-4.x-2026.11.17,wazuh-alerts-4.x-2026.11.16/_update_by_query?")
    assert "ignore_unavailable=true" in req["path"] and "allow_no_indices=true" in req["path"]
    assert "alert_time" not in req["json"]["script"]["params"]["ai"]


def test_indices_not_named_by_day_fall_back_to_the_pattern(indexer, clock, caplog):
    # "wazuh-alerts-*" or a monthly index name: the guessed day indices never hold the alert
    caplog.set_level(logging.WARNING)
    indexer.updated = [0, 0, 1, 1]
    s = sink(indexer, clock=clock, index_pattern="wazuh-alerts-*")
    s.write(dict(REC, alert_time="2026-11-17T15:30:00Z"))
    assert s.process_due() == 0
    clock.advance(61)
    assert s.process_due() == 1
    paths = [r["path"].split("/_update_by_query")[0] for r in indexer.requests]
    assert paths == ["/wazuh-alerts-2026.11.17,wazuh-alerts-2026.11.16"] * 2 + ["/wazuh-alerts-*"]
    assert "day index" in caplog.text
    s.write(dict(REC, event_id="2", alert_time="2026-11-17T15:30:00Z"))
    assert s.process_due() == 1
    assert indexer.requests[-1]["path"].startswith("/wazuh-alerts-*/_update_by_query?")


def test_late_alert_in_its_day_index_keeps_narrowing(indexer, clock):
    indexer.updated = [0, 1, 1]
    s = sink(indexer, clock=clock)
    s.write(dict(REC, alert_time="2026-11-17T15:30:00Z"))
    s.process_due()
    clock.advance(61)
    assert s.process_due() == 1 and len(indexer.requests) == 2
    s.write(dict(REC, event_id="2", alert_time="2026-11-17T15:30:00Z"))
    s.process_due()
    assert indexer.requests[-1]["path"].startswith("/wazuh-alerts-4.x-2026.11.17,")


def test_scoped_event_id_matches_id_and_manager(indexer):
    s = sink(indexer)
    s.write(dict(REC, event_id="1793610025.112971@node-2"))
    assert s.process_due() == 1
    assert indexer.requests[0]["json"]["query"] == {"bool": {"filter": [
        {"term": {"id": "1793610025.112971"}}, {"term": {"manager.name": "node-2"}}]}}


def test_problem_is_set_while_the_indexer_fails(indexer, clock):
    indexer.status = [503]
    s = sink(indexer, clock=clock)
    assert s.problem() is None
    s.write(REC)
    s.process_due()
    assert s.problem() == "wazuh_indexer output failing"
    clock.advance(3)
    s.process_due()
    assert s.problem() is None


def _outage(indexer, clock, s, seconds):
    """Indexer answers 503 for about `seconds`; the sink keeps retrying with its backoff."""
    indexer.status = [503] * 100
    end = clock.t + seconds
    while clock.t < end:
        s.process_due()
        clock.advance(1)
    indexer.status = []


def test_an_outage_does_not_count_toward_giving_up(indexer, clock):
    s = sink(indexer, clock=clock, max_wait_s=10)
    s.write(REC)
    _outage(indexer, clock, s, 40)
    clock.advance(60)
    assert s.process_due() == 1 and s.pending == 0
    assert s.stats()["given_up"] == 0


def test_after_an_outage_alerts_get_a_new_wait_window(indexer, clock):
    s = sink(indexer, clock=clock, max_wait_s=10)
    s.write(REC)
    _outage(indexer, clock, s, 40)
    clock.advance(60)
    indexer.updated = [0] * 100  # the alert is not indexed yet: Wazuh catches up after the outage too
    s.process_due()
    assert s.pending == 1  # not given up right away
    for _ in range(15):
        clock.advance(2)
        s.process_due()
    assert s.pending == 0 and s.stats()["given_up"] == 1


def test_queue_survives_a_restart(indexer, clock, tmp_path):
    from siem_with_llm.store import Store
    store = Store(tmp_path / "s.db")
    indexer.status = [503] * 10
    first = sink(indexer, clock=clock, store=store)
    first.write(REC)
    first.write(dict(REC, event_id="2"))
    first.process_due()
    first.close()
    indexer.status = []
    second = sink(indexer, clock=Clock(), store=store)
    assert second.pending == 2
    assert second.process_due() == 2 and second.pending == 0
    assert sink(indexer, clock=Clock(), store=store).pending == 0  # written ones are gone from the database


def test_sources_of_another_sink_are_not_loaded(indexer, tmp_path):
    from siem_with_llm.store import Store
    store = Store(tmp_path / "s.db")
    store.outbox_add("wazuh_indexer:elsewhere:9200", {"event_id": "x"}, 0.0)
    assert sink(indexer, store=store).pending == 0


def test_stats_count_waiting_dropped_and_given_up(indexer, clock):
    s = sink(indexer, clock=clock, max_pending=2, max_wait_s=5)
    indexer.updated = [0] * 100
    for i in range(3):
        s.write(dict(REC, event_id=f"e{i}"))
    st = s.stats()
    assert st["pending"] == 2 and st["dropped"] == 1 and st["given_up"] == 0
    clock.advance(4)
    assert s.stats()["oldest_s"] == 4
    for _ in range(10):
        s.process_due()
        clock.advance(2)
    assert s.stats()["given_up"] == 2 and s.stats()["pending"] == 0 and s.stats()["oldest_s"] == 0


def test_build_sinks_hands_the_store_to_the_indexer(tmp_path):
    from siem_with_llm.outputs import build_sinks
    from siem_with_llm.store import Store
    store = Store(tmp_path / "s.db")
    spec = {"type": "wazuh_indexer", "url": "https://127.0.0.1:9", "username": "svc"}
    [s] = build_sinks([spec], {"SIEM_WITH_LLM_INDEXER_PASSWORD": "pw"}, store=store)
    try:
        s.write(REC)
        assert store.outbox_count(s.name) == 1
    finally:
        s.close()
