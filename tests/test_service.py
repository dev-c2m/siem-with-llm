import json
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from siem_with_llm.cli import main
from siem_with_llm.config import load_config
from siem_with_llm.service import Service
from siem_with_llm.store import JudgmentRecord, Store

ROOT = Path(__file__).parents[1]
KEY = "test-ingest-key-0123456789"


def write_cfg(tmp_path, llm_url, host="127.0.0.1"):
    text = (f"llm: {{base_url: '{llm_url}', concurrency: 2, timeout_s: 5}}\n"
            f"question_pack: '{(ROOT / 'question_packs' / 'web.yaml').as_posix()}'\n"
            f"sources: {{generic: '{(ROOT / 'mappings' / 'generic.yaml').as_posix()}'}}\n"
            f"service: {{host: '{host}', port: 0, db_path: s.db}}\n"
            "outputs: [{type: jsonl, path: out/j.jsonl}]\n"
            # two correct fp judgments have a Wilson lower bound of 0.34
            "promotion: {min_samples: 2, min_fp_judgments: 2, min_fp_precision: 0.3}\n")
    p = tmp_path / "cfg.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def post(addr, path, body):
    req = urllib.request.Request(f"http://{addr[0]}:{addr[1]}{path}", data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {KEY}"})
    return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5)


def test_service_end_to_end(tmp_path, llm_stub):
    cfg = load_config(write_cfg(tmp_path, llm_stub.url), env={})
    svc = Service(cfg, env={"SIEM_WITH_LLM_INGEST_KEY": KEY})
    svc.start()
    try:
        events = [{"id": f"e{i}", "rule_id": "31103", "src_ip": "203.0.113.5"} for i in range(2)]
        assert post(svc.address, "/v1/events/generic", events).status == 202
        out = tmp_path / "out" / "j.jsonl"
        for _ in range(100):
            if out.exists() and len(out.read_text(encoding="utf-8").splitlines()) == 2:
                break
            time.sleep(0.05)
        recs = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
        assert {r["event_id"] for r in recs} == {"e0", "e1"} and svc.store.pending_count() == 0
    finally:
        svc.stop()
    n_requests = len(llm_stub.requests)
    svc2 = Service(cfg, env={"SIEM_WITH_LLM_INGEST_KEY": KEY})
    svc2.start()
    time.sleep(0.3)
    svc2.stop()
    assert len(llm_stub.requests) == n_requests  # not judged again after a restart


def test_cli_modes_and_feedback(tmp_path, llm_stub, capsys):
    cfgp = write_cfg(tmp_path, llm_stub.url)
    s = Store(tmp_path / "s.db")
    t0 = datetime(2026, 11, 18, tzinfo=timezone.utc)
    for e in ("e1", "e2"):
        s.save_judgment(JudgmentRecord("generic", e, "1", "fp", 0.99, "none", 0, "observe", {}, "fake", 1.0, t0))
    s.close()
    assert main(["modes", "set", "--config", str(cfgp), "generic", "1", "prioritize", "--actor", "analyst1"]) == 0
    assert main(["modes", "set", "--config", str(cfgp), "generic", "1", "auto_close", "--actor", "analyst1"]) == 2
    assert "samples 0/2" in capsys.readouterr().err
    csvp = tmp_path / "fb.csv"
    csvp.write_text("event_id,label\ne1,fp\ne2,fp\n", encoding="utf-8")
    assert main(["feedback", "import", "--config", str(cfgp), str(csvp), "--source", "generic"]) == 0
    assert "Imported 2 labels" in capsys.readouterr().out
    assert main(["modes", "set", "--config", str(cfgp), "generic", "1", "auto_close", "--actor", "analyst1"]) == 0
    assert main(["modes", "list", "--config", str(cfgp)]) == 0
    listing = capsys.readouterr().out
    assert "generic" in listing and "auto_close" in listing
    assert main(["modes", "history", "--config", str(cfgp)]) == 0 and "set_mode" in capsys.readouterr().out


def test_serve_refuses_remote_without_key(tmp_path, llm_stub, capsys, monkeypatch):
    monkeypatch.delenv("SIEM_WITH_LLM_INGEST_KEY", raising=False)
    assert main(["serve", "--config", str(write_cfg(tmp_path, llm_stub.url, host="0.0.0.0"))]) == 2
    assert "API key" in capsys.readouterr().err


def test_cli_reports_database_errors(tmp_path, llm_stub, capsys):
    cfgp = write_cfg(tmp_path, llm_stub.url)
    (tmp_path / "s.db").write_bytes(b"this is not a sqlite database" * 100)
    assert main(["modes", "list", "--config", str(cfgp)]) == 2
    err = capsys.readouterr().err
    assert err.startswith("error: ") and "Traceback" not in err


def test_replay_recent_judgments_to_indexer_like_sinks(tmp_path):
    from datetime import timedelta

    from siem_with_llm.service import replay_recent

    class Replaying:
        name, replay_window_s = "ix", 300.0

        def __init__(self):
            self.records = []

        def write(self, r):
            self.records.append(r)

    class Plain(Replaying):
        replay_window_s = None

    now = datetime(2026, 11, 18, 1, 0, tzinfo=timezone.utc)
    store = Store(tmp_path / "s.db")
    for eid, age in (("old", 301), ("new", 30)):
        store.save_judgment(JudgmentRecord("wazuh", eid, "31103", "fp", 0.9, "none", 0, "observe", {}, "m", 1.0,
                                           now - timedelta(seconds=age)))
    ix, plain = Replaying(), Plain()
    assert replay_recent(store, [ix, plain], now) == 1
    assert [r["event_id"] for r in ix.records] == ["new"] and plain.records == []


def _auto_cfg(tmp_path, llm_url, concurrency="auto"):
    text = write_cfg(tmp_path, llm_url).read_text(encoding="utf-8").replace("concurrency: 2", f"concurrency: {concurrency}")
    p = tmp_path / "auto.yaml"
    p.write_text(text, encoding="utf-8")
    return load_config(p, env={})


def test_concurrency_auto_uses_the_servers_slots(tmp_path, llm_stub, caplog):
    llm_stub.props_body = json.dumps({"total_slots": 3}).encode()
    with caplog.at_level("INFO"):
        svc = Service(_auto_cfg(tmp_path, llm_stub.url), env={})
    try:
        assert svc.worker.judge.concurrency == 3 and svc.worker.batch_size == 6
        assert "LLM server reports 3 slots" in caplog.text
    finally:
        svc.stop()


def test_concurrency_auto_falls_back(tmp_path, llm_stub, caplog):
    with caplog.at_level("INFO"):
        svc = Service(_auto_cfg(tmp_path, llm_stub.url), env={})
    try:
        assert svc.worker.judge.concurrency == 4 and svc.worker.batch_size == 8
        assert "using 4" in caplog.text
    finally:
        svc.stop()


def test_numeric_concurrency_does_not_ask_the_server(tmp_path, llm_stub):
    llm_stub.props_body = json.dumps({"total_slots": 8}).encode()
    svc = Service(_auto_cfg(tmp_path, llm_stub.url, concurrency=3), env={})
    try:
        assert svc.worker.judge.concurrency == 3 and "/props" not in llm_stub.get_paths
    finally:
        svc.stop()


def test_concurrency_auto_is_capped(tmp_path, llm_stub, caplog):
    llm_stub.props_body = json.dumps({"total_slots": 1000}).encode()
    with caplog.at_level("INFO"):
        svc = Service(_auto_cfg(tmp_path, llm_stub.url), env={})
    try:
        assert svc.worker.judge.concurrency == 64 and "using 64" in caplog.text
    finally:
        svc.stop()
