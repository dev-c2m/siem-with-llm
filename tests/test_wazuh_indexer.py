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
    assert bulk["ndjson"][1] == {"script": {"lang": "painless", "source": "ctx._source.ai = params.ai",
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
    assert "1 judgments waiting" in caplog.text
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
