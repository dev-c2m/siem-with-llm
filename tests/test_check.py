import base64
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from siem_with_llm.check import run_checks
from siem_with_llm.cli import main

ROOT = Path(__file__).parents[1]
ALERT_INDEX = "wazuh-alerts-4.x-2026.12.09"


def _template_fields(props, prefix="ai."):
    out = {}
    for name, spec in props.items():
        if "properties" in spec:
            out.update(_template_fields(spec["properties"], f"{prefix}{name}."))
        else:
            out[f"{prefix}{name}"] = spec
    return out


AI_TEMPLATE = json.loads((ROOT / "integrations" / "wazuh" / "ai-template.json").read_text(encoding="utf-8"))
AI_FIELDS = _template_fields(AI_TEMPLATE["mappings"]["properties"]["ai"]["properties"])


def field_mappings(index, leave_out=()):
    """GET <index>/_mapping/field/ai.* of an index that maps the template's fields but `leave_out`."""
    return {index: {"mappings": {name: {"full_name": name, "mapping": {name.rsplit(".", 1)[1]: spec}}
                                 for name, spec in AI_FIELDS.items() if name not in leave_out}}}


def security_error(permission):
    cause = {"type": "security_exception",
             "reason": f"no permissions for [{permission}] and User [name=siem-with-llm, backend_roles=[]]"}
    return {"error": {"root_cause": [cause], **cause}, "status": 403}


class Indexer:
    """An OpenSearch with the security plugin, for authinfo, _msearch and _bulk only.

    auth: status of GET authinfo. msearch / bulk: (status, body) of the whole request; the default bodies
    find one alert and answer the bulk update with "document missing", as for a role that may write.
    """

    def __init__(self):
        self.requests = []
        self.auth = (200, {"user_name": "siem-with-llm", "roles": ["siem_with_llm"]})
        self.msearch = (200, {"responses": [{"hits": {"hits": [{"_index": ALERT_INDEX, "_id": "a1"}]}}]})
        self.bulk = (200, {"errors": True, "items": [{"update": {
            "_index": ALERT_INDEX, "_id": "x", "status": 404,
            "error": {"type": "document_missing_exception", "reason": "[x]: document missing"}}}]})
        self.fields = (200, field_mappings(ALERT_INDEX))
        me = self

        class Handler(BaseHTTPRequestHandler):
            def _any(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8")
                me.requests.append({"method": self.command, "path": self.path, "headers": dict(self.headers.items()),
                                    "ndjson": [json.loads(x) for x in raw.splitlines() if x.strip()]})
                if self.path.startswith("/_plugins/_security/authinfo"):
                    status, out = me.auth
                elif self.path.startswith("/_msearch"):
                    status, out = me.msearch
                elif self.path.startswith("/_bulk"):
                    status, out = me.bulk
                elif "/_mapping/field/" in self.path:
                    status, out = me.fields
                else:
                    status, out = 404, {"error": "no handler"}
                body = json.dumps(out).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = _any

            def log_message(self, *args):
                pass

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    @property
    def host(self):
        return self.url.removeprefix("http://")


@pytest.fixture
def indexer():
    ix = Indexer()
    yield ix
    ix.srv.shutdown()
    ix.srv.server_close()


def write_cfg(tmp_path, llm_url, outputs=None, llm=None, service=None, **top):
    data = {
        "llm": {"base_url": llm_url, "timeout_s": 2, "concurrency": 2, **(llm or {})},
        "question_pack": str(ROOT / "question_packs" / "web.yaml"),
        "block_exempt_cidrs_file": str(ROOT / "config" / "block-exempt.example.txt"),
        "sources": {"generic": str(ROOT / "mappings" / "generic.yaml")},
        "service": {"db_path": str(tmp_path / "data" / "s.db"), **(service or {})},
        "outputs": outputs or [{"type": "jsonl", "path": str(tmp_path / "out" / "j.jsonl")}],
        **top,
    }
    p = tmp_path / "cfg.yaml"
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    return p


def indexer_output(ix, **kw):
    return [{"type": "wazuh_indexer", "url": ix.url, "username": "siem-with-llm", "password_env": "IDX_PW", **kw}]


def results(path, env=None):
    return {r.name: r for r in run_checks(path, env={} if env is None else env)}


def statuses(path, env=None):
    return {name: r.status for name, r in results(path, env).items()}


def test_check_all_ok_exit_0(tmp_path, llm_stub, capsys):
    path = write_cfg(tmp_path, llm_stub.url)
    assert statuses(path) == {"config": "OK", "question pack": "OK", "mapping generic": "OK",
                              "block-exempt list": "OK", "ingest": "OK", "llm server": "OK", "llm logprobs": "OK"}
    assert main(["check", "--config", str(path)]) == 0
    out = capsys.readouterr().out
    assert out.strip().splitlines()[-1] == "all checks passed"
    assert "OK   llm logprobs: Yes/No are 100% of the top 20 candidates" in out
    # Nothing is created: no database, no output file.
    assert not (tmp_path / "data").exists() and not (tmp_path / "out").exists()
    assert len(llm_stub.requests) == 2  # one question per run
    req = llm_stub.requests[0]
    assert req["max_tokens"] == 1 and req["logprobs"] is True and req["top_logprobs"] == 20


def test_check_bad_config_fails_once(tmp_path, capsys):
    path = write_cfg(tmp_path, "http://127.0.0.1:9", llm={"bogus": 1})
    assert main(["check", "--config", str(path)]) == 1
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[0].startswith("FAIL config: unknown keys in 'llm': bogus") and lines[-1] == "1 check failed"
    assert len(lines) == 2


def test_check_missing_files_fail(tmp_path, llm_stub):
    path = write_cfg(tmp_path, llm_stub.url, question_pack=str(tmp_path / "nope.yaml"),
                     block_exempt_cidrs_file=str(tmp_path / "nope.txt"),
                     sources={"generic": str(tmp_path / "nope-map.yaml")})
    r = results(path)
    assert r["question pack"].status == "FAIL" and "nope.yaml" in r["question pack"].detail
    assert r["mapping generic"].status == "FAIL" and "nope-map.yaml" in r["mapping generic"].detail
    assert r["block-exempt list"].status == "FAIL"
    assert r["llm server"].status == "OK"


def test_check_ingest_on_non_loopback_needs_a_key(tmp_path, llm_stub):
    path = write_cfg(tmp_path, llm_stub.url, service={"host": "0.0.0.0"})
    r = results(path)
    assert r["ingest"].status == "FAIL" and "SIEM_WITH_LLM_INGEST_KEY" in r["ingest"].detail
    r = results(path, env={"SIEM_WITH_LLM_INGEST_KEY": "k"})
    assert r["ingest"].status == "OK" and "key set in SIEM_WITH_LLM_INGEST_KEY" in r["ingest"].detail


def test_check_llm_down_fails_and_skips_logprobs(tmp_path, capsys):
    path = write_cfg(tmp_path, "http://127.0.0.1:9")
    r = results(path)
    assert r["llm server"].status == "FAIL" and "connection error" in r["llm server"].detail
    assert r["llm logprobs"].status == "SKIP"
    assert main(["check", "--config", str(path)]) == 1
    assert capsys.readouterr().out.strip().endswith("1 check failed")


def test_check_llm_http_401_names_the_key_variable(tmp_path, llm_stub):
    llm_stub.set_handler(lambda req: (401, b'{"error": "unauthorized"}'))
    r = results(write_cfg(tmp_path, llm_stub.url))
    assert r["llm server"].status == "FAIL" and "HTTP 401" in r["llm server"].detail
    assert "SIEM_WITH_LLM_API_KEY is not set" in r["llm server"].detail


def test_check_llm_without_logprobs_fails(tmp_path, llm_stub):
    llm_stub.set_handler(lambda req: (200, json.dumps({"choices": [{"message": {"content": "Yes"}}]}).encode()))
    r = results(write_cfg(tmp_path, llm_stub.url))
    assert r["llm server"].status == "OK"
    assert r["llm logprobs"].status == "FAIL" and "top_logprobs" in r["llm logprobs"].detail


def tl(*pairs):
    return json.dumps({"choices": [{"message": {"content": pairs[0][0]}, "logprobs": {"content": [
        {"top_logprobs": [{"token": t, "logprob": lp} for t, lp in pairs]}]}}]}).encode()


def test_check_llm_without_yes_no_fails(tmp_path, llm_stub):
    llm_stub.set_handler(lambda req: (200, tl(("<think>", -0.01), ("Sure", -5.0))))
    r = results(write_cfg(tmp_path, llm_stub.url))
    assert r["llm logprobs"].status == "FAIL" and "no Yes or No" in r["llm logprobs"].detail


def test_check_llm_low_coverage_fails(tmp_path, llm_stub):
    llm_stub.set_handler(lambda req: (200, tl(("Sure", -0.05), ("Yes", -3.0))))
    r = results(write_cfg(tmp_path, llm_stub.url))
    assert r["llm logprobs"].status == "FAIL" and "policy.min_coverage" in r["llm logprobs"].detail


def test_check_reports_model_and_slots_for_auto_concurrency(tmp_path, llm_stub):
    llm_stub.models_body = json.dumps({"data": [{"id": "/models/qwen-test.gguf"}]}).encode()
    llm_stub.props_body = json.dumps({"total_slots": 3}).encode()
    r = results(write_cfg(tmp_path, llm_stub.url, llm={"concurrency": "auto"}))
    assert "model qwen-test.gguf" in r["llm server"].detail and "3 slots" in r["llm server"].detail
    llm_stub.props_body = None
    r = results(write_cfg(tmp_path, llm_stub.url, llm={"concurrency": "auto"}))
    assert "did not report its slots, using 4" in r["llm server"].detail


def test_check_indexer_ok_sends_harmless_requests(tmp_path, llm_stub, indexer):
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=indexer_output(indexer)), env={"IDX_PW": "pw"})
    name = f"indexer {indexer.host}"
    assert [r[f"{name} {k}"].status for k in ("password", "login", "search", "write", "ai mapping")] == ["OK"] * 5
    auth, search, bulk, fields = indexer.requests
    assert fields["method"] == "GET" and fields["path"] == "/wazuh-alerts-4.x-*/_mapping/field/ai.*"
    assert auth["method"] == "GET" and auth["path"] == "/_plugins/_security/authinfo"
    assert auth["headers"]["Authorization"] == "Basic " + base64.b64encode(b"siem-with-llm:pw").decode()
    assert search["path"] == "/_msearch" and search["ndjson"] == [
        {"index": "wazuh-alerts-4.x-*", "ignore_unavailable": True, "allow_no_indices": True},
        {"query": {"match_all": {}}, "size": 1, "_source": False,
         "sort": [{"timestamp": {"order": "desc", "unmapped_type": "date"}}]}]  # the newest alert's index
    head, action = bulk["ndjson"]
    assert bulk["path"].startswith("/_bulk")
    assert head["update"]["_index"] == ALERT_INDEX and head["update"]["_id"].startswith("siem-with-llm-check-")
    assert head["update"]["_id"] != "a1"  # never the alert that was found
    assert action == {"script": {"lang": "painless", "source": "ctx.op = 'noop'"}}  # no upsert, no change


def test_check_indexer_missing_password_fails(tmp_path, llm_stub, indexer):
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=indexer_output(indexer)))
    name = f"indexer {indexer.host}"
    assert r[f"{name} password"].status == "FAIL" and "IDX_PW" in r[f"{name} password"].detail
    assert [r[f"{name} {k}"].status for k in ("login", "search", "write", "ai mapping")] == ["SKIP"] * 4
    assert indexer.requests == []


def test_check_indexer_wrong_password(tmp_path, llm_stub, indexer):
    indexer.auth = (401, {"error": "Unauthorized"})
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=indexer_output(indexer)), env={"IDX_PW": "bad"})
    name = f"indexer {indexer.host}"
    assert r[f"{name} login"].status == "FAIL" and "wrong username or password" in r[f"{name} login"].detail
    assert [r[f"{name} {k}"].status for k in ("search", "write", "ai mapping")] == ["SKIP"] * 3
    assert len(indexer.requests) == 1


def test_check_indexer_unreachable(tmp_path, llm_stub):
    out = [{"type": "wazuh_indexer", "url": "http://127.0.0.1:9", "username": "u", "password_env": "IDX_PW"}]
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=out), env={"IDX_PW": "pw"})
    assert r["indexer 127.0.0.1:9 login"].status == "FAIL"
    assert r["indexer 127.0.0.1:9 search"].status == "SKIP"


def test_check_indexer_missing_msearch_permission(tmp_path, llm_stub, indexer):
    indexer.msearch = (403, security_error("indices:data/read/msearch"))
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=indexer_output(indexer)), env={"IDX_PW": "pw"})
    name = f"indexer {indexer.host}"
    assert r[f"{name} login"].status == "OK"
    assert r[f"{name} search"].status == "FAIL" and "indices:data/read/msearch" in r[f"{name} search"].detail
    assert r[f"{name} write"].status == "SKIP"


def test_check_indexer_missing_index_read(tmp_path, llm_stub, indexer):
    indexer.msearch = (200, {"responses": [security_error("indices:data/read/search")]})
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=indexer_output(indexer)), env={"IDX_PW": "pw"})
    name = f"indexer {indexer.host}"
    assert r[f"{name} search"].status == "FAIL" and "HTTP 403 security_exception" in r[f"{name} search"].detail
    assert r[f"{name} write"].status == "SKIP"


def test_check_indexer_missing_bulk_permission(tmp_path, llm_stub, indexer):
    err = security_error("indices:data/write/bulk[s]")
    indexer.bulk = (200, {"errors": True, "items": [{"update": {"status": 403, "error": err["error"]}}]})
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=indexer_output(indexer)), env={"IDX_PW": "pw"})
    name = f"indexer {indexer.host}"
    assert r[f"{name} search"].status == "OK"
    assert r[f"{name} write"].status == "FAIL" and "indices:data/write/bulk[s]" in r[f"{name} write"].detail
    indexer.bulk = (403, security_error("indices:data/write/bulk"))
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=indexer_output(indexer)), env={"IDX_PW": "pw"})
    assert r[f"{name} write"].status == "FAIL" and "indices:data/write/bulk]" in r[f"{name} write"].detail


def test_check_indexer_no_alerts_skips_write(tmp_path, llm_stub, indexer):
    indexer.msearch = (200, {"responses": [{"hits": {"hits": []}}]})
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=indexer_output(indexer)), env={"IDX_PW": "pw"})
    name = f"indexer {indexer.host}"
    assert r[f"{name} search"].status == "OK" and "no alerts yet" in r[f"{name} search"].detail
    assert r[f"{name} write"].status == "SKIP" and "after the first alert" in r[f"{name} write"].detail
    assert not any(q["path"].startswith("/_bulk") for q in indexer.requests)


def test_check_indexer_separate_index_skips_write(tmp_path, llm_stub, indexer):
    out = indexer_output(indexer, write_to_alert=False)
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=out), env={"IDX_PW": "pw"})
    name = f"indexer {indexer.host}"
    assert r[f"{name} login"].status == "OK" and f"{name} search" not in r and f"{name} ai mapping" not in r
    assert r[f"{name} write"].status == "SKIP" and "siem-with-llm-judgments" in r[f"{name} write"].detail
    assert [q["path"] for q in indexer.requests] == ["/_plugins/_security/authinfo"]


def test_check_indexer_ai_mapping_missing_fields_fail(tmp_path, llm_stub, indexer):
    # An upgrade added fields, and the mapping was not applied again to the existing indices.
    new = ("ai.feedback.label", "ai.feedback.at", "ai.feedback_key")
    indexer.fields = (200, {**field_mappings("wazuh-alerts-4.x-2026.12.08", leave_out=new),
                            **field_mappings("wazuh-alerts-4.x-2026.12.09", leave_out=new),
                            **field_mappings("wazuh-alerts-4.x-2026.12.10"),
                            "wazuh-alerts-4.x-2026.01.01": {"mappings": {}}})
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=indexer_output(indexer)), env={"IDX_PW": "pw"})
    res = r[f"indexer {indexer.host} ai mapping"]
    assert res.status == "FAIL"
    assert res.detail.startswith("wazuh-alerts-4.x-2026.12.09 lacks ai.feedback.at, ai.feedback.label, "
                                 "ai.feedback_key; 2 other indices also lack ai fields")
    assert "ai-mapping.json" in res.detail and "HTTP 403" in res.detail


def test_check_indexer_ai_mapping_follows_the_question_pack(tmp_path, llm_stub, indexer):
    pack = yaml.safe_load((ROOT / "question_packs" / "web.yaml").read_text(encoding="utf-8"))
    pack["questions"].append(dict(pack["questions"][0], key="exfil"))
    pack_path = tmp_path / "pack.yaml"
    pack_path.write_text(yaml.safe_dump(pack), encoding="utf-8")
    path = write_cfg(tmp_path, llm_stub.url, outputs=indexer_output(indexer), question_pack=str(pack_path))
    res = results(path, env={"IDX_PW": "pw"})[f"indexer {indexer.host} ai mapping"]
    assert res.status == "FAIL" and "lacks ai.probs.exfil;" in res.detail
    assert "ai.probs.exfil is not in the shipped mapping: add them under ai in ai-mapping.json" in res.detail


def test_check_indexer_ai_mapping_only_older_indices_lacking_warns(tmp_path, llm_stub, indexer):
    # Judgments go to the newest alert's index; older ones lose only the labels for their alerts.
    new = ("ai.feedback.label", "ai.feedback.at")
    indexer.fields = (200, {**field_mappings("wazuh-alerts-4.x-2026.12.07", leave_out=new),
                            **field_mappings("wazuh-alerts-4.x-2026.12.08", leave_out=new),
                            **field_mappings(ALERT_INDEX)})
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=indexer_output(indexer)), env={"IDX_PW": "pw"})
    res = r[f"indexer {indexer.host} ai mapping"]
    assert res.status == "WARN"  # does not fail the run
    assert res.detail.startswith(f"{ALERT_INDEX} maps every ai field, but 2 older indices "
                                 "(e.g. wazuh-alerts-4.x-2026.12.07) lack ai.feedback.at, ai.feedback.label: labels")
    assert "ai-mapping.json" in res.detail and "not in the shipped mapping" not in res.detail


def test_check_indexer_ai_mapping_without_alerts_looks_at_the_newest_index_by_name(tmp_path, llm_stub, indexer):
    indexer.msearch = (200, {"responses": [{"hits": {"hits": []}}]})
    indexer.fields = (200, {**field_mappings("wazuh-alerts-4.x-2026.12.08"),
                            **field_mappings("wazuh-alerts-4.x-2026.12.10", leave_out=("ai.reason",))})
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=indexer_output(indexer)), env={"IDX_PW": "pw"})
    res = r[f"indexer {indexer.host} ai mapping"]
    assert res.status == "FAIL" and res.detail.startswith("wazuh-alerts-4.x-2026.12.10 lacks ai.reason;")


def test_check_indexer_ai_mapping_unreadable_skips(tmp_path, llm_stub, indexer):
    indexer.fields = (403, security_error("indices:admin/mappings/fields/get"))
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=indexer_output(indexer)), env={"IDX_PW": "pw"})
    res = r[f"indexer {indexer.host} ai mapping"]
    assert res.status == "SKIP" and "indices:admin/mappings/fields/get" in res.detail
    indexer.fields = (200, {})
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=indexer_output(indexer)), env={"IDX_PW": "pw"})
    res = r[f"indexer {indexer.host} ai mapping"]
    assert res.status == "SKIP" and "no index" in res.detail


def test_check_never_prints_secrets(tmp_path, llm_stub, indexer, capsys, monkeypatch):
    llm_stub.set_handler(lambda req: (401, b'{"error": "unauthorized"}'))
    indexer.msearch = (403, security_error("indices:data/read/msearch"))
    secrets = {"SIEM_WITH_LLM_API_KEY": "llm-key-c4f1", "SIEM_WITH_LLM_INGEST_KEY": "ingest-key-9b2e",
               "IDX_PW": "indexer-pw-77d0"}
    for k, v in secrets.items():
        monkeypatch.setenv(k, v)
    url_pw = "urlpass-5e3a"
    user_url = llm_stub.url.replace("http://", f"http://admin:{url_pw}@")  # audit-allow: fake credential to test that check never prints URL passwords
    path = write_cfg(tmp_path, user_url, outputs=indexer_output(indexer), service={"host": "0.0.0.0"})
    assert main(["check", "--config", str(path)]) == 1
    captured = capsys.readouterr()
    text = captured.out + captured.err
    for value in [*secrets.values(), url_pw, base64.b64encode(b"siem-with-llm:indexer-pw-77d0").decode()]:
        assert value not in text
    assert "llm server" in text and "admin" not in text


@pytest.fixture
def fake_dns(monkeypatch):
    """Resolves syslog.example to the addresses set in names; other names resolve as usual."""
    real = socket.getaddrinfo
    names = {"syslog.example": ["::1", "127.0.0.1"]}

    def fake(host, port, family=0, type=0, proto=0, flags=0):
        if host not in names:
            return real(host, port, family, type, proto, flags)
        if not names[host]:
            raise socket.gaierror("Name or service not known")
        return [(socket.AF_INET6, type, 0, "", (a, port, 0, 0)) if ":" in a else
                (socket.AF_INET, type, 0, "", (a, port)) for a in names[host]]

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return names


def syslog_output(**kw):
    return [{"type": "syslog", "host": "syslog.example", "port": 5514, **kw}]


def test_check_warns_when_a_udp_syslog_name_has_several_addresses(tmp_path, llm_stub, fake_dns, capsys):
    path = write_cfg(tmp_path, llm_stub.url, outputs=syslog_output(protocol="udp"))
    r = results(path)["syslog syslog.example:5514/udp"]
    assert r.status == "WARN" and "127.0.0.1" in r.detail and "::1" in r.detail and "IP address" in r.detail
    assert main(["check", "--config", str(path)]) == 0  # a warning does not fail the run
    lines = capsys.readouterr().out.strip().splitlines()
    assert any(line.startswith("WARN syslog syslog.example:5514/udp: ") for line in lines)
    assert lines[-1] == "all checks passed, 1 warning"


def test_check_syslog_single_address_and_tcp_are_ok(tmp_path, llm_stub, fake_dns):
    fake_dns["syslog.example"] = ["192.0.2.7"]
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=syslog_output()))["syslog syslog.example:5514/udp"]
    assert r.status == "OK" and r.detail == "sends to 192.0.2.7"
    # TCP tries each address in turn and a refused connection is an error, so several addresses are fine.
    fake_dns["syslog.example"] = ["2001:db8::7", "192.0.2.7"]
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=syslog_output(protocol="tcp")))
    assert r["syslog syslog.example:5514/tcp"].status == "OK"
    assert r["syslog syslog.example:5514/tcp"].detail == "tries 2001:db8::7, 192.0.2.7 in turn"


def test_check_syslog_fails_on_unknown_name_or_protocol(tmp_path, llm_stub, fake_dns):
    fake_dns["syslog.example"] = []
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=syslog_output()))["syslog syslog.example:5514/udp"]
    assert r.status == "FAIL" and "cannot resolve syslog.example" in r.detail
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=syslog_output(protocol="tls")))
    assert r["syslog syslog.example:5514/tls"].status == "FAIL"
    assert "udp or tcp" in r["syslog syslog.example:5514/tls"].detail


def test_check_syslog_ipv6_literal_is_bracketed(tmp_path, llm_stub, fake_dns):
    fake_dns["2001:db8::7"] = ["2001:db8::7"]
    out = [{"type": "syslog", "host": "2001:db8::7", "port": 5514}]
    r = results(write_cfg(tmp_path, llm_stub.url, outputs=out))["syslog [2001:db8::7]:5514/udp"]
    assert r.status == "OK" and r.detail == "sends to 2001:db8::7"
