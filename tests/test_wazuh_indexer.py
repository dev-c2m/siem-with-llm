import json
import logging
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from siem_with_llm.outputs import ai_fields
from siem_with_llm.store import Store
from siem_with_llm.wazuh_indexer import FEEDBACK_SCRIPT, JUDGMENT_SCRIPT, WazuhIndexerSink, target_indices

REC = {"event_id": "1793610025.112971", "source": "wazuh", "rule_id": "31103", "verdict": "tp_failed",
       "confidence": 0.98, "ai_action": "none", "risk_score": 50, "mode": "observe",
       "probs": {"attack": 0.98, "success": 0.01, "benign": 0.0}, "model": "m", "judged_at": "2026-11-18T00:00:00Z"}


class FakeIndexer:
    """Minimal OpenSearch stand-in for _msearch, _bulk and _doc PUTs.

    status: queued HTTP statuses for whole requests (200 when empty); errors: bodies for non-2xx answers.
    found: queued 1/0 per _msearch item, whether the alert is indexed (1 when empty).
    item_errors: queued (status, error) per _msearch item, used before `found` while not empty.
    item_status / item_errors_bulk: queued status and error per _bulk item (200 when empty).
    on_request: called as each request arrives.
    """

    def __init__(self):
        self.requests = []
        self.status = []
        self.errors = []
        self.found = []
        self.item_errors = []
        self.item_status = []
        self.bulk_errors = []
        self.on_request = None
        me = self

        class Handler(BaseHTTPRequestHandler):
            def _any(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8")
                ndjson = "ndjson" in self.headers.get("Content-Type", "")
                lines = [json.loads(x) for x in raw.splitlines() if x.strip()] if ndjson else None
                me.requests.append({"method": self.command, "path": self.path, "headers": dict(self.headers.items()),
                                    "json": json.loads(raw) if raw and not ndjson else None, "ndjson": lines})
                if me.on_request:
                    me.on_request()
                status = me.status.pop(0) if me.status else 200
                if status >= 300:
                    out = me.errors.pop(0) if me.errors else {"error": "failed"}
                elif self.path.startswith("/_msearch"):
                    out = {"responses": [me._search_item(h, n) for n, h in enumerate(lines[0::2])]}
                elif self.path.startswith("/_bulk"):
                    items = []
                    for head in lines[0::2]:
                        st = me.item_status.pop(0) if me.item_status else 200
                        item = dict(head["update"], status=st)
                        if st >= 300:
                            item["error"] = me.bulk_errors.pop(0) if me.bulk_errors else {"type": "x", "reason": "y"}
                        items.append({"update": item})
                    out = {"errors": any(i["update"]["status"] >= 300 for i in items), "items": items}
                else:
                    out = {"result": "created"}
                body = json.dumps(out).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_POST = do_PUT = _any

            def log_message(self, *args):
                pass

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def _search_item(self, head, n):
        if self.item_errors:
            st, err = self.item_errors.pop(0)
            return {"error": err, "status": st}
        if not (self.found.pop(0) if self.found else 1):
            return {"hits": {"hits": []}}
        index = head["index"].split(",")[0]
        index = index.replace("*", "2026.11.18")
        return {"hits": {"hits": [{"_index": index, "_id": f"doc{len(self.requests)}-{n}"}]}}

    def searches(self):
        return [r for r in self.requests if r["path"].startswith("/_msearch")]

    def bulks(self):
        return [r for r in self.requests if r["path"].startswith("/_bulk")]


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


def test_writes_with_msearch_then_bulk(indexer):
    s = sink(indexer)
    s.write(REC)
    assert s.process_due() == 1
    search, bulk = indexer.requests
    assert search["method"] == "POST" and search["path"] == "/_msearch"
    assert search["headers"]["Content-Type"] == "application/x-ndjson"
    assert search["ndjson"][0] == {"index": "wazuh-alerts-4.x-*", "ignore_unavailable": True, "allow_no_indices": True}
    assert search["ndjson"][1] == {"query": {"term": {"id": "1793610025.112971"}}, "size": 1, "_source": False}
    assert bulk["path"] == "/_bulk?refresh=false"
    assert bulk["ndjson"][0] == {"update": {"_index": "wazuh-alerts-4.x-2026.11.18", "_id": "doc1-0",
                                            "retry_on_conflict": 3}}
    assert bulk["ndjson"][1] == {"script": {"lang": "painless", "source": JUDGMENT_SCRIPT,
                                            "params": {"ai": ai_fields(REC)}}}
    assert all(r["headers"]["Authorization"].startswith("Basic ") for r in indexer.requests)
    assert not any("_update_by_query" in r["path"] for r in indexer.requests)
    assert s.name == f"wazuh_indexer:127.0.0.1:{indexer.srv.server_address[1]}"


def test_batch_writes_indexed_and_waits_for_the_rest(indexer, clock):
    indexer.found = [1, 0, 1]
    s = sink(indexer, clock=clock)
    for i in range(3):
        s.write(dict(REC, event_id=f"e{i}"))
    assert s.process_due() == 2 and s.pending == 1
    assert len(indexer.bulks()[0]["ndjson"]) == 4
    clock.advance(2.1)
    assert s.process_due() == 1 and s.pending == 0
    assert indexer.searches()[-1]["ndjson"][1]["query"] == {"term": {"id": "e1"}}


def test_large_backlog_is_written_in_batches_of_200(indexer):
    s = sink(indexer)
    for i in range(450):
        s.write(dict(REC, event_id=f"e{i}"))
    assert s.process_due() == 450 and s.pending == 0
    assert [len(r["ndjson"]) // 2 for r in indexer.searches()] == [200, 200, 50]
    assert [len(r["ndjson"]) // 2 for r in indexer.bulks()] == [200, 200, 50]


def test_bulk_item_429_pauses_and_keeps_only_failed(indexer, clock, caplog):
    caplog.set_level(logging.WARNING)
    indexer.item_status = [200, 429, 200]
    s = sink(indexer, clock=clock)
    for i in range(3):
        s.write(dict(REC, event_id=f"e{i}"))
    assert s.process_due() == 2 and s.pending == 1
    assert s.problem() == "wazuh_indexer output failing" and "HTTP 429" in caplog.text
    assert "1 writes waiting" in caplog.text
    n = len(indexer.requests)
    clock.advance(1.0)
    assert s.process_due() == 0 and len(indexer.requests) == n  # paused
    clock.advance(1.1)
    assert s.process_due() == 1 and s.pending == 0
    assert indexer.searches()[-1]["ndjson"][1]["query"] == {"term": {"id": "e1"}}


def test_a_full_pass_stops_at_the_first_indexer_wide_failure(indexer, clock):
    indexer.item_status = [429] + [200] * 199
    s = sink(indexer, clock=clock)
    for i in range(450):
        s.write(dict(REC, event_id=f"e{i}"))
    assert s.process_due() == 199 and s.pending == 251
    assert len(indexer.searches()) == 1 and len(indexer.bulks()) == 1


def test_missing_permission_is_indexer_wide_with_reason(indexer, clock, caplog):
    caplog.set_level(logging.DEBUG)
    indexer.status = [403]
    indexer.errors = [{"error": {"root_cause": [{
        "type": "security_exception",
        "reason": "no permissions for [indices:data/read/msearch] and User [name=svc]"}]}, "status": 403}]
    s = sink(indexer, clock=clock, password="-".join(["s3cret", "value"]))
    s.write(REC)
    assert s.process_due() == 0 and s.pending == 1 and s.problem() == "wazuh_indexer output failing"
    assert "no permissions for [indices:data/read/msearch]" in caplog.text
    assert "s3cret" not in caplog.text and "Basic" not in caplog.text


def test_msearch_item_error_affects_only_that_judgment(indexer, clock, caplog):
    caplog.set_level(logging.WARNING)
    indexer.item_errors = [(400, {"root_cause": [{"type": "query_shard_exception", "reason": "bad query"}]})]
    s = sink(indexer, clock=clock)
    s.write(dict(REC, event_id="e0"))
    s.write(dict(REC, event_id="e1"))
    assert s.process_due() == 1 and s.pending == 1 and s.problem() is None
    assert "query_shard_exception: bad query" in caplog.text and "e0" in caplog.text
    clock.advance(2.1)
    assert s.process_due() == 1 and s.pending == 0


def test_msearch_item_429_pauses_after_writing_what_was_found(indexer, clock):
    indexer.item_errors = [(429, {"type": "rejected_execution_exception", "reason": "too many"})]
    s = sink(indexer, clock=clock)
    for i in range(3):
        s.write(dict(REC, event_id=f"e{i}"))
    assert s.process_due() == 2 and s.pending == 1 and s.problem() == "wazuh_indexer output failing"
    assert len(indexer.bulks()[0]["ndjson"]) == 4
    clock.advance(2.1)
    assert s.process_due() == 1 and s.pending == 0 and s.problem() is None


def test_bulk_404_waits_like_not_indexed(indexer, clock, caplog):
    caplog.set_level(logging.WARNING)
    indexer.item_status = [404]
    s = sink(indexer, clock=clock)
    s.write(REC)
    assert s.process_due() == 0 and s.pending == 1 and caplog.text == ""
    clock.advance(2.1)
    assert s.process_due() == 1


def test_retries_until_indexed(indexer, clock):
    indexer.found = [0, 0, 1]
    s = sink(indexer, clock=clock)
    s.write(REC)
    assert s.process_due() == 0
    clock.advance(1.9)
    assert s.process_due() == 0 and len(indexer.searches()) == 1
    clock.advance(0.2)
    assert s.process_due() == 0 and len(indexer.searches()) == 2
    clock.advance(5.0)
    assert s.process_due() == 1 and len(indexer.searches()) == 3 and s.pending == 0


def test_gives_up_after_max_wait(indexer, clock, caplog):
    caplog.set_level(logging.WARNING)
    indexer.found = [0] * 100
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
        if indexer.bulks():
            break
        threading.Event().wait(0.02)
    s.close()
    assert len(indexer.searches()) == 1 and len(indexer.bulks()) == 1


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


def test_bulk_item_failure_reason_is_logged(indexer, clock, caplog):
    caplog.set_level(logging.WARNING)
    indexer.item_status = [403]
    indexer.bulk_errors = [{"type": "security_exception", "reason": "no permissions for [indices:data/write/update]"}]
    s = sink(indexer, clock=clock)
    s.write(REC)
    s.process_due()
    assert "HTTP 403" in caplog.text and "security_exception" in caplog.text
    assert "indices:data/write/update" in caplog.text and s.problem() == "wazuh_indexer output failing"


def test_bulk_item_conflict_is_retried_for_that_judgment(indexer, clock, caplog):
    caplog.set_level(logging.WARNING)
    indexer.item_status = [409, 200]
    indexer.bulk_errors = [{"type": "version_conflict_engine_exception", "reason": "conflict"}]
    s = sink(indexer, clock=clock)
    s.write(dict(REC, event_id="e0"))
    s.write(dict(REC, event_id="e1"))
    assert s.process_due() == 1 and s.pending == 1 and s.problem() is None
    assert "version_conflict_engine_exception" in caplog.text
    clock.advance(2.1)
    assert s.process_due() == 1


READ_ONLY = {"type": "cluster_block_exception",
             "reason": "index [wazuh-alerts-4.x-2026.11.01] blocked by: [FORBIDDEN/8/index write (api)];"}


def test_read_only_index_fails_only_that_judgment_until_given_up(indexer, clock):
    indexer.item_status = [403, 200]
    indexer.bulk_errors = [READ_ONLY]
    s = sink(indexer, clock=clock, max_wait_s=30)
    s.write(dict(REC, event_id="old"))
    s.write(dict(REC, event_id="new"))
    assert s.process_due() == 1 and s.pending == 1 and s.problem() is None
    indexer.item_status = [403] * 50
    indexer.bulk_errors = [READ_ONLY] * 50
    for _ in range(40):
        clock.advance(5.0)
        s.process_due()
        assert s.problem() is None
    assert s.pending == 0 and s.stats()["given_up"] == 1


def test_bulk_item_5xx_beside_written_items_fails_only_that_judgment(indexer, clock):
    indexer.item_status = [503, 200]
    s = sink(indexer, clock=clock)
    s.write(dict(REC, event_id="e0"))
    s.write(dict(REC, event_id="e1"))
    assert s.process_due() == 1 and s.pending == 1 and s.problem() is None


def test_bulk_5xx_on_every_item_pauses(indexer, clock):
    indexer.item_status = [503, 503]
    s = sink(indexer, clock=clock)
    s.write(dict(REC, event_id="e0"))
    s.write(dict(REC, event_id="e1"))
    assert s.process_due() == 0 and s.pending == 2 and s.problem() == "wazuh_indexer output failing"


def test_msearch_item_5xx_beside_found_items_fails_only_that_judgment(indexer, clock):
    indexer.item_errors = [(503, {"type": "no_shard_available_action_exception", "reason": "no shards"})]
    s = sink(indexer, clock=clock)
    s.write(dict(REC, event_id="e0"))
    s.write(dict(REC, event_id="e1"))
    assert s.process_due() == 1 and s.pending == 1 and s.problem() is None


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
    s.write(dict(REC, event_id="bad", confidence=object()))  # not JSON-serializable
    s.write(REC)
    assert s.process_due() == 1 and s.pending == 1
    assert len(indexer.bulks()[0]["ndjson"]) == 2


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
    indexer.found = [0] * 100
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
    assert s.pending == 1 and s.process_due() == 1 and len(indexer.bulks()[0]["ndjson"]) == 2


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


def test_search_targets_day_indices_and_ignores_missing_ones(indexer):
    s = sink(indexer)
    s.write(dict(REC, alert_time="2026-11-17T15:30:00Z"))
    assert s.process_due() == 1
    head = indexer.searches()[0]["ndjson"][0]
    assert head == {"index": "wazuh-alerts-4.x-2026.11.17,wazuh-alerts-4.x-2026.11.16",
                    "ignore_unavailable": True, "allow_no_indices": True}
    assert indexer.bulks()[0]["ndjson"][0]["update"]["_index"] == "wazuh-alerts-4.x-2026.11.17"
    assert "alert_time" not in indexer.bulks()[0]["ndjson"][1]["script"]["params"]["ai"]


def test_indices_not_named_by_day_fall_back_to_the_pattern(indexer, clock, caplog):
    # "wazuh-alerts-*" or a monthly index name: the guessed day indices never hold the alert
    caplog.set_level(logging.WARNING)
    indexer.found = [0, 0, 1, 1]
    s = sink(indexer, clock=clock, index_pattern="wazuh-alerts-*")
    s.write(dict(REC, alert_time="2026-11-17T15:30:00Z"))
    assert s.process_due() == 0
    clock.advance(61)
    assert s.process_due() == 1
    targets = [r["ndjson"][0]["index"] for r in indexer.searches()]
    assert targets == ["wazuh-alerts-2026.11.17,wazuh-alerts-2026.11.16"] * 2 + ["wazuh-alerts-*"]
    assert "day index" in caplog.text
    s.write(dict(REC, event_id="2", alert_time="2026-11-17T15:30:00Z"))
    assert s.process_due() == 1
    assert indexer.searches()[-1]["ndjson"][0]["index"] == "wazuh-alerts-*"


def test_late_alert_in_its_day_index_keeps_narrowing(indexer, clock):
    indexer.found = [0, 1, 1]
    s = sink(indexer, clock=clock)
    s.write(dict(REC, alert_time="2026-11-17T15:30:00Z"))
    s.process_due()
    clock.advance(61)
    assert s.process_due() == 1 and len(indexer.searches()) == 2
    s.write(dict(REC, event_id="2", alert_time="2026-11-17T15:30:00Z"))
    s.process_due()
    assert indexer.searches()[-1]["ndjson"][0]["index"].startswith("wazuh-alerts-4.x-2026.11.17,")


def test_scoped_event_id_matches_id_and_manager(indexer):
    s = sink(indexer)
    s.write(dict(REC, event_id="1793610025.112971@node-2"))
    assert s.process_due() == 1
    assert indexer.searches()[0]["ndjson"][1]["query"] == {"bool": {"filter": [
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
    indexer.found = [0] * 100  # the alert is not indexed yet: Wazuh catches up after the outage too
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
    indexer.found = [0] * 100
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


def test_pending_counts_entries_being_written(indexer, clock):
    s = sink(indexer, clock=clock)
    for i in range(3):
        s.write(dict(REC, event_id=f"e{i}"))
    clock.advance(4)
    seen = []
    indexer.on_request = lambda: seen.append((s.pending, s.stats()["pending"], s.stats()["oldest_s"]))
    assert s.process_due() == 3
    assert len(seen) == 2 and all(x == (3, 3, 4) for x in seen)
    assert s.pending == 0 and s.stats()["oldest_s"] == 0


MAPPING_PUT = {"type": "security_exception",
               "reason": "no permissions for [indices:admin/mapping/put] and User [name=svc, backend_roles=[]]"}


def unmapped_indexer(s, index_of, lacking):
    """Replaces the sink's requests: event id -> its alert's index; writes to `lacking` indices get the
    mapping/put 403, the rest succeed. Returns the list of written event ids."""
    written, found = [], {}

    def request(method, path, body):
        if path.startswith("/_msearch"):
            hits = []
            for n, query in enumerate(body[1::2]):
                eid = json.dumps(query).split('"id": "')[1].split('"')[0]
                found[f"d-{eid}"] = eid
                hits.append({"hits": {"hits": [{"_index": index_of(eid), "_id": f"d-{eid}"}]}})
            return {"responses": hits}
        items = []
        for head in body[0::2]:
            index, eid = head["update"]["_index"], found[head["update"]["_id"]]
            if index in lacking:
                items.append({"update": {"status": 403, "error": MAPPING_PUT}})
            else:
                written.append(eid)
                items.append({"update": {"status": 200}})
        return {"items": items}

    s._request = request
    return written


YESTERDAY, TODAY = "wazuh-alerts-4.x-2026.12.09", "wazuh-alerts-4.x-2026.12.10"


def by_day(eid):
    return YESTERDAY if eid.startswith("old") else TODAY


def judgment(eid, alert_time):
    return dict(REC, event_id=eid, alert_time=alert_time)


def test_missing_field_mapping_beside_a_newer_alert_written_to_another_index_fails_only_that_write(clock, caplog):
    # An alert from before midnight goes to yesterday's index, which lacks the newest ai fields.
    caplog.set_level(logging.WARNING)
    s = WazuhIndexerSink("http://127.0.0.1:9", "svc", "pw", clock=clock, start_thread=False)
    written = unmapped_indexer(s, by_day, {YESTERDAY})
    s.write(judgment("old", "2026-12-09T23:59:58Z"))
    s.write(judgment("new", "2026-12-10T00:00:01Z"))
    assert s.process_due() == 1 and written == ["new"] and s.pending == 1 and s.problem() is None
    assert f"{YESTERDAY} lacks a mapping" in caplog.text
    assert "apply integrations/wazuh/ai-mapping.json to every index of wazuh-alerts-4.x-*" in caplog.text


def test_missing_field_mapping_of_an_old_alert_alone_in_its_batch_uses_an_earlier_write(clock, caplog):
    # The newer alert's judgment was written in an earlier pass; the old one is retried alone and given up.
    caplog.set_level(logging.WARNING)
    s = WazuhIndexerSink("http://127.0.0.1:9", "svc", "pw", clock=clock, start_thread=False, max_wait_s=60)
    unmapped_indexer(s, by_day, {YESTERDAY})
    s.write(judgment("new", "2026-12-10T00:00:01Z"))
    assert s.process_due() == 1
    s.write(judgment("old", "2026-12-09T23:59:58Z"))
    for _ in range(30):
        s.process_due()
        assert s.problem() is None
        clock.advance(5)
    assert s.pending == 0 and s.stats()["given_up"] == 1 and "indexer failing" not in caplog.text


def test_old_alert_waits_for_a_newer_judgment_then_is_given_up(clock, tmp_path):
    # Sparse traffic after midnight: until a newer alert is written to today's index, nothing tells
    # yesterday's index from a current one that lacks the mapping, so writes pause.
    store = Store(tmp_path / "s.db")
    s = WazuhIndexerSink("http://127.0.0.1:9", "svc", "pw", clock=clock, start_thread=False, max_wait_s=300,
                         store=store)
    unmapped_indexer(s, by_day, {YESTERDAY})
    s.write(judgment("old", "2026-12-09T23:59:58Z"))
    downs, was_down, given_up_at = 0, False, None
    for step in range(1200):
        if step == 200:
            s.write(judgment("new", "2026-12-10T00:03:20Z"))
        s.process_due()
        down = s.problem() is not None
        downs += down and not was_down
        was_down = down
        if given_up_at is None and s.stats()["given_up"]:
            given_up_at = step
        clock.advance(1)
    assert downs == 1 and not was_down
    assert given_up_at is not None and 200 + 300 <= given_up_at <= 200 + 60 + 300 + 60  # pause, then retry delays
    assert s.pending == 0 and store.outbox_count(s.name) == 0


def test_missing_field_mapping_of_the_newest_alert_pauses_even_if_an_older_one_took_its_write(clock, caplog):
    caplog.set_level(logging.WARNING)
    s = WazuhIndexerSink("http://127.0.0.1:9", "svc", "pw", clock=clock, start_thread=False)
    written = unmapped_indexer(s, lambda eid: TODAY if eid.startswith("new") else YESTERDAY, {TODAY})
    s.write(judgment("old", "2026-12-09T10:00:00Z"))
    assert s.process_due() == 1
    s.write(judgment("new", "2026-12-10T10:00:00Z"))
    assert s.process_due() == 0 and written == ["old"] and s.problem() == "wazuh_indexer output failing"
    assert f"{TODAY} lacks a field mapping" in caplog.text and "ai-mapping.json" in caplog.text


@pytest.mark.parametrize("old_time", [None, "not a time"])
def test_missing_field_mapping_without_an_alert_time_pauses(clock, old_time):
    s = WazuhIndexerSink("http://127.0.0.1:9", "svc", "pw", clock=clock, start_thread=False)
    unmapped_indexer(s, by_day, {YESTERDAY})
    s.write(judgment("new", "2026-12-10T12:00:00Z"))
    assert s.process_due() == 1
    s.write(judgment("old", old_time))
    assert s.process_due() == 0 and s.problem() == "wazuh_indexer output failing"


def test_missing_field_mapping_where_a_newer_alert_was_written_pauses(clock):
    # The same index took a newer alert's judgment, so it may well be the current one.
    s = WazuhIndexerSink("http://127.0.0.1:9", "svc", "pw", clock=clock, start_thread=False)
    unmapped_indexer(s, lambda eid: TODAY, set())
    s.write(judgment("new", "2026-12-10T12:00:00Z"))
    assert s.process_due() == 1
    unmapped_indexer(s, lambda eid: TODAY, {TODAY})
    s.write(judgment("old", "2026-12-10T10:00:00Z"))
    assert s.process_due() == 0 and s.problem() == "wazuh_indexer output failing"


def test_an_alert_time_in_the_future_is_not_taken_for_the_newest(clock):
    # One alert from a host with a wrong clock must not make the current index look like an old one.
    now = datetime(2026, 12, 10, 10, tzinfo=timezone.utc)
    s = WazuhIndexerSink("http://127.0.0.1:9", "svc", "pw", clock=clock, start_thread=False, wall_clock=lambda: now)
    written = unmapped_indexer(s, lambda eid: "wazuh-alerts-4.x-2027.06.01" if eid == "future" else TODAY, {TODAY})
    s.write(judgment("future", "2027-06-01T00:00:00Z"))
    s.write(judgment("current", "2026-12-10T09:59:00Z"))  # today's index lacks the mapping
    assert s.process_due() == 1 and written == ["future"] and s.problem() == "wazuh_indexer output failing"


def test_the_newest_judged_alert_is_forgotten_after_a_day(clock):
    s = WazuhIndexerSink("http://127.0.0.1:9", "svc", "pw", clock=clock, start_thread=False)
    unmapped_indexer(s, by_day, {YESTERDAY})
    s.write(judgment("new", "2026-12-10T00:00:01Z"))
    assert s.process_due() == 1
    clock.advance(86400)
    s.write(judgment("old", "2026-12-09T23:59:58Z"))
    assert s.process_due() == 0 and s.problem() == "wazuh_indexer output failing"


def test_index_names_are_not_compared(clock):
    # After switching from daily indices to rollover, the current index sorts before yesterday's.
    s = WazuhIndexerSink("http://127.0.0.1:9", "svc", "pw", clock=clock, start_thread=False)
    rollover = "wazuh-alerts-4.x-000005"
    written = unmapped_indexer(s, lambda eid: YESTERDAY if eid.startswith("old") else rollover, {YESTERDAY})
    s.write(judgment("old", "2026-12-09T23:59:58Z"))
    s.write(judgment("new", "2026-12-10T00:00:01Z"))
    assert s.process_due() == 1 and written == ["new"] and s.problem() is None


def test_missing_field_mapping_alone_pauses(indexer, clock, caplog):
    # Nothing newer has been written: the current index may be the one lacking the mapping.
    caplog.set_level(logging.WARNING)
    indexer.item_status = [403]
    indexer.bulk_errors = [MAPPING_PUT]
    s = sink(indexer, clock=clock)
    s.write(dict(REC, alert_time="2026-11-18T10:00:00Z"))
    assert s.process_due() == 0 and s.problem() == "wazuh_indexer output failing"
    assert "indices:admin/mapping/put" in caplog.text


FB = {"event_id": REC["event_id"], "source": "wazuh", "alert_time": None,
      "feedback": {"label": "fp", "at": "2026-11-18T01:00:00Z"}}
AT = datetime(2026, 11, 18, 1, tzinfo=timezone.utc)


def label(store, sink_name, record=FB, label=None):
    """What `feedback import` or POST /v1/feedback does: saves the label and queues it for the indexer."""
    if label is not None:
        record = dict(record, feedback=dict(record["feedback"], label=label))
    store.upsert_feedback(record["source"], record["event_id"], record["feedback"]["label"], None, AT,
                          outbox=[(sink_name, record)])


def run_scripts(bulks):
    """Applies the bulk updates to one alert document the way the two Painless scripts do."""
    doc = {}
    for r in bulks:
        for action in r["ndjson"][1::2]:
            script = action["script"]
            if script["source"] == JUDGMENT_SCRIPT:
                ai = dict(script["params"]["ai"])
                old = doc.get("ai")
                if isinstance(old, dict) and old.get("feedback") is not None:
                    ai["feedback"] = old["feedback"]
                doc["ai"] = ai
            else:
                assert script["source"] == FEEDBACK_SCRIPT
                if not isinstance(doc.get("ai"), dict):
                    doc["ai"] = {}
                doc["ai"]["feedback"] = script["params"]["feedback"]
    return doc


def test_scripts_change_only_their_part_of_ai():
    assert "new HashMap(params.ai)" in JUDGMENT_SCRIPT and "old.get('feedback')" in JUDGMENT_SCRIPT
    assert "ctx._source.ai.put('feedback', params.feedback)" in FEEDBACK_SCRIPT and "params.ai" not in FEEDBACK_SCRIPT


def test_feedback_is_written_with_the_feedback_script(indexer, tmp_path):
    store = Store(tmp_path / "s.db")
    s = sink(indexer, store=store)
    label(store, s.name)
    label(store, s.name, dict(FB, event_id="2", alert_time="2026-11-17T15:30:00Z"))
    assert s.process_due() == 2 and s.pending == 0 and store.outbox_count(s.name) == 0
    search, bulk = indexer.requests
    # Without the judgment's alert time, the alert's day is unknown.
    assert [h["index"] for h in search["ndjson"][0::2]] == [
        "wazuh-alerts-4.x-*", "wazuh-alerts-4.x-2026.11.17,wazuh-alerts-4.x-2026.11.16"]
    assert bulk["ndjson"][1] == {"script": {"lang": "painless", "source": FEEDBACK_SCRIPT,
                                            "params": {"feedback": FB["feedback"]}}}
    assert run_scripts([bulk]) == {"ai": {"feedback": FB["feedback"]}}  # an alert not judged yet gets an ai object


def test_feedback_from_before_a_restart_is_sent(indexer, tmp_path):
    from siem_with_llm.outputs import indexer_sink_name
    store = Store(tmp_path / "s.db")
    label(store, indexer_sink_name(indexer.url))  # e.g. by `feedback import` while the service was stopped
    s = sink(indexer, store=store)
    assert s.process_due() == 1 and store.outbox_count(s.name) == 0


def test_feedback_added_while_running_is_sent(indexer, clock, tmp_path):
    store = Store(tmp_path / "s.db")
    s = sink(indexer, clock=clock, store=store)
    assert s.process_due() == 0
    label(store, s.name)  # by `feedback import`, another process
    assert s.process_due() == 0  # read from the database every 2 s
    clock.advance(2.0)
    assert s.process_due() == 1 and s.pending == 0


def test_feedback_row_with_a_reused_id_is_still_sent(indexer, clock, tmp_path):
    store = Store(tmp_path / "s.db")
    s = sink(indexer, clock=clock, store=store)
    label(store, s.name)
    [(first_id, *_)] = store.outbox_load(s.name, 10)
    assert s.process_due() == 1
    label(store, s.name, dict(FB, event_id="2"))
    assert store.outbox_load(s.name, 10)[0][0] == first_id  # SQLite gives a deleted last row's id out again
    clock.advance(2.0)
    assert s.process_due() == 1 and store.outbox_count(s.name) == 0


def test_newer_feedback_supersedes_queued_older_one(indexer, clock, tmp_path):
    indexer.found = [0]  # the alert is not in the index at the first try
    store = Store(tmp_path / "s.db")
    s = sink(indexer, clock=clock, store=store)
    label(store, s.name)
    assert s.process_due() == 0 and s.pending == 1
    label(store, s.name, label="tp_failed")  # the analyst corrected the label
    clock.advance(2.1)
    assert s.process_due() == 1 and s.pending == 0 and store.outbox_count(s.name) == 0
    [bulk] = indexer.bulks()
    assert len(bulk["ndjson"]) == 2 and bulk["ndjson"][1]["script"]["params"]["feedback"]["label"] == "tp_failed"


@pytest.mark.parametrize("feedback_first", [False, True])
def test_judgment_and_feedback_keep_each_other(indexer, clock, tmp_path, feedback_first):
    store = Store(tmp_path / "s.db")
    s = sink(indexer, clock=clock, store=store)
    if feedback_first:
        label(store, s.name)
        assert s.process_due() == 1
        s.write(REC)
    else:
        s.write(REC)
        assert s.process_due() == 1
        clock.advance(2.0)
        label(store, s.name)
    assert s.process_due() == 1 and s.pending == 0
    doc = run_scripts(indexer.bulks())
    assert doc["ai"]["verdict"] == "tp_failed" and doc["ai"]["feedback"] == FB["feedback"]


def test_separate_index_mode_drops_feedback_rows(indexer, tmp_path):
    store = Store(tmp_path / "s.db")
    s = sink(indexer, store=store, write_to_alert=False)
    label(store, s.name)  # queued while the output still wrote to alerts
    assert s.process_due() == 0 and s.pending == 0 and indexer.requests == []
    assert store.outbox_count(s.name) == 0


def test_feedback_of_another_source_is_dropped(indexer, tmp_path):
    store = Store(tmp_path / "s.db")
    s = sink(indexer, store=store, sources={"wazuh"})
    label(store, s.name, dict(FB, source="generic"))
    assert s.process_due() == 0 and indexer.requests == [] and store.outbox_count(s.name) == 0


def test_label_for_an_index_without_the_feedback_mapping_is_given_up_without_pausing(indexer, clock, tmp_path, caplog):
    # Labels often go to old alerts in indices the new mapping was never applied to.
    caplog.set_level(logging.WARNING)
    indexer.item_status = [403] * 100
    indexer.bulk_errors = [MAPPING_PUT] * 100
    store = Store(tmp_path / "s.db")
    s = sink(indexer, clock=clock, store=store, max_wait_s=60)
    label(store, s.name)
    for _ in range(30):
        s.process_due()
        assert s.problem() is None
        clock.advance(5)
    assert s.pending == 0 and store.outbox_count(s.name) == 0 and s.stats()["given_up"] == 1
    assert "indexer failing" not in caplog.text
    assert caplog.text.count("lacks a mapping for a new ai field") == 1
    assert "gave up on 1 label" in caplog.text
    assert "wazuh-alerts-4.x-2026.11.18 lacks a field mapping (HTTP 403)" in caplog.text


def test_labels_without_the_mapping_are_logged_once_per_index(indexer, clock, tmp_path, caplog):
    caplog.set_level(logging.WARNING)
    indexer.item_status = [403, 403]
    indexer.bulk_errors = [MAPPING_PUT, MAPPING_PUT]
    store = Store(tmp_path / "s.db")
    s = sink(indexer, clock=clock, store=store)
    label(store, s.name)
    label(store, s.name, dict(FB, event_id="2"))
    assert s.process_due() == 0 and s.pending == 2 and s.problem() is None
    assert caplog.text.count("lacks a mapping for a new ai field") == 1
    assert "2 labels could not be written" in caplog.text


def test_judgment_without_its_mapping_pauses_even_when_labels_beside_it_are_written(indexer, clock, tmp_path):
    indexer.item_status = [403, 200]
    indexer.bulk_errors = [MAPPING_PUT]
    store = Store(tmp_path / "s.db")
    s = sink(indexer, clock=clock, store=store)
    s.write(REC)
    label(store, s.name, dict(FB, event_id="2"))
    assert s.process_due() == 1 and s.pending == 1 and s.problem() == "wazuh_indexer output failing"


def test_label_changed_since_its_row_was_queued_is_not_sent(indexer, clock, tmp_path):
    # The newer label's row was written and deleted, but deleting the old one failed.
    store = Store(tmp_path / "s.db")
    s = sink(indexer, clock=clock, store=store)
    label(store, s.name)
    store.upsert_feedback("wazuh", FB["event_id"], "tp_failed", None, AT)
    assert s.process_due() == 0 and indexer.requests == [] and store.outbox_count(s.name) == 0


@pytest.mark.parametrize("changed", [False, True])
def test_label_given_under_a_bare_id_follows_it_to_the_full_id(indexer, clock, tmp_path, changed):
    # The label came before the judgment, under the bare id; the judgment moved it to id@manager.
    store = Store(tmp_path / "s.db")
    s = sink(indexer, clock=clock, store=store)
    label(store, s.name)
    full = f"{FB['event_id']}@node-1"
    store.rekey_feedback("wazuh", FB["event_id"], full)
    if changed:  # then the analyst corrected it under the full id
        label(store, s.name, dict(FB, event_id=full), label="tp_failed")
    assert s.process_due() == 1 and store.outbox_count(s.name) == 0
    [bulk] = indexer.bulks()
    assert [a["script"]["params"]["feedback"]["label"] for a in bulk["ndjson"][1::2]] == (
        ["tp_failed"] if changed else ["fp"])
