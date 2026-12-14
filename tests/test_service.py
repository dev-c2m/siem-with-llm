import json
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import pytest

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


def test_feedback_import_uses_the_only_source(tmp_path, llm_stub, capsys):
    cfgp = write_cfg(tmp_path, llm_stub.url)
    csvp = tmp_path / "fb.csv"
    csvp.write_text("event_id,label\ne1,fp\n", encoding="utf-8")
    assert main(["feedback", "import", "--config", str(cfgp), str(csvp)]) == 0
    assert "Imported 1 label" in capsys.readouterr().out


def test_feedback_import_queues_labels_for_the_indexer_without_its_password(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("SIEM_WITH_LLM_INDEXER_PASSWORD", raising=False)
    cfgp = tmp_path / "cfg.yaml"
    cfgp.write_text(
        "llm: {base_url: 'http://127.0.0.1:9'}\n"
        f"question_pack: '{(ROOT / 'question_packs' / 'web.yaml').as_posix()}'\n"
        f"sources: {{generic: '{(ROOT / 'mappings' / 'generic.yaml').as_posix()}', "
        f"wazuh: '{(ROOT / 'mappings' / 'wazuh.yaml').as_posix()}'}}\n"
        "service: {db_path: s.db}\n"
        "outputs: [{type: wazuh_indexer, url: 'https://192.0.2.10:9200', username: siem-with-llm}]\n",
        encoding="utf-8")
    csvp = tmp_path / "discover.csv"
    csvp.write_text("ai.feedback_key,id,manager.name,rule.id,label\n"
                    "wazuh:1793610025.112971@node-1,1793610025.112971,node-1,31103,fp\n"
                    "-,1793610026.1,node-1,31103,tp_failed\n"
                    "generic:e1,,,1,fp\n"
                    "-,1793610027.5,node-1,31103,\n", encoding="utf-8")
    assert main(["feedback", "import", "--config", str(cfgp), str(csvp), "--source", "wazuh"]) == 0
    out = capsys.readouterr().out
    assert "Imported 3 labels" in out and "1 row without a label skipped" in out
    assert "2 labels queued for the Wazuh indexer" in out
    s = Store(tmp_path / "s.db")
    # The output writes the sources whose mapping is for Wazuh alerts, so not generic.
    rows = s.outbox_load("wazuh_indexer:192.0.2.10:9200", 10)
    assert [r["event_id"] for _, r, _, _ in rows] == ["1793610025.112971@node-1", "1793610026.1@node-1"]
    assert s.feedback_label("generic", "e1") == "fp"
    s.close()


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


class _Worker:
    llm_up = None
    last_pass_at = 100.0


class _Sink:
    def __init__(self, problem=None):
        self._p = problem

    def problem(self):
        return self._p


def test_monitor_reports_llm_worker_db_and_outputs(tmp_path):
    from siem_with_llm.service import ServiceMonitor
    store = Store(tmp_path / "s.db")
    w = _Worker()
    t = {"now": 110.0}
    m = ServiceMonitor(w, [_Sink(), object()], store, stall_s=60, monotonic=lambda: t["now"])
    assert m.problems() == []
    assert m.gauges() == {"siem_with_llm_worker_last_pass_seconds": 10.0}
    w.llm_up = False
    t["now"] = 200.0
    m2 = ServiceMonitor(w, [_Sink("wazuh_indexer output failing")], store, stall_s=60, monotonic=lambda: t["now"])
    assert m2.problems() == ["llm server not answering", "worker stalled", "wazuh_indexer output failing"]
    assert m2.gauges()["siem_with_llm_llm_up"] == 0
    store.close()
    assert "database not writable" in m.problems()


def test_monitor_stall_time_covers_a_slow_batch():
    from siem_with_llm.service import stall_seconds
    assert stall_seconds(llm_timeout_s=30, n_questions=4) == 30 * 4 * 2 + 60


def test_db_lock_allows_one_holder(tmp_path):
    from siem_with_llm.service import DbLock, ServiceLockError
    first = DbLock(tmp_path / "s.db")
    with pytest.raises(ServiceLockError, match="another siem-with-llm service"):
        DbLock(tmp_path / "s.db")
    first.release()
    DbLock(tmp_path / "s.db").release()


def test_second_service_on_one_database_is_refused(tmp_path, llm_stub):
    from siem_with_llm.service import ServiceLockError
    cfg = load_config(write_cfg(tmp_path, llm_stub.url), env={})
    svc = Service(cfg, env={"SIEM_WITH_LLM_INGEST_KEY": KEY})
    try:
        with pytest.raises(ServiceLockError):
            Service(cfg, env={"SIEM_WITH_LLM_INGEST_KEY": KEY})
    finally:
        svc.stop()
    Service(cfg, env={"SIEM_WITH_LLM_INGEST_KEY": KEY}).stop()  # free again after stop


def test_cli_still_reads_the_database_while_the_service_runs(tmp_path, llm_stub, capsys):
    cfgp = write_cfg(tmp_path, llm_stub.url)
    svc = Service(load_config(cfgp, env={}), env={"SIEM_WITH_LLM_INGEST_KEY": KEY})
    try:
        assert main(["modes", "list", "--config", str(cfgp)]) == 0
    finally:
        svc.stop()


def test_cli_backup_while_the_service_runs(tmp_path, llm_stub, capsys):
    cfgp = write_cfg(tmp_path, llm_stub.url)
    svc = Service(load_config(cfgp, env={}), env={"SIEM_WITH_LLM_INGEST_KEY": KEY})
    svc.start()
    try:
        events = [{"id": f"e{i}", "rule_id": "31103", "src_ip": "203.0.113.5"} for i in range(3)]
        assert post(svc.address, "/v1/events/generic", events).status == 202
        for _ in range(100):
            if svc.store.get_judgment("generic", "e2") is not None:
                break
            time.sleep(0.05)
        assert svc.store.get_judgment("generic", "e2") is not None
        assert main(["backup", "--config", str(cfgp), str(tmp_path / "b.db")]) == 0
        assert "integrity ok" in capsys.readouterr().out
    finally:
        svc.stop()
    copy = Store(tmp_path / "b.db")
    assert copy.get_judgment("generic", "e2") is not None
    copy.close()


def test_sigterm_stops_serve_like_ctrl_c():
    import signal
    from siem_with_llm.cli import install_stop_signals
    old = signal.getsignal(signal.SIGTERM)
    try:
        install_stop_signals()
        with pytest.raises(KeyboardInterrupt):
            signal.raise_signal(signal.SIGTERM)
            time.sleep(0.2)
    finally:
        signal.signal(signal.SIGTERM, old)


def test_monitor_reports_output_queue_metrics(tmp_path):
    from siem_with_llm.service import ServiceMonitor

    class Ix:
        def stats(self):
            return {"pending": 3, "oldest_s": 12.5, "given_up": 1, "dropped": 2}

    m = ServiceMonitor(_Worker(), [Ix(), object()], Store(tmp_path / "s.db"), stall_s=60, monotonic=lambda: 100.0)
    g, c = m.gauges(), m.counters()
    assert g["siem_with_llm_output_pending"] == 3 and g["siem_with_llm_output_oldest_seconds"] == 12.5
    assert c == {"siem_with_llm_output_given_up_total": 1, "siem_with_llm_output_dropped_total": 2}
