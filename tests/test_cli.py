import json
from pathlib import Path

from siem_with_llm.cli import main

ROOT = Path(__file__).parents[1]


def write_cfg(tmp_path, url):
    text = (ROOT / "config.example.yaml").read_text(encoding="utf-8")
    text = text.replace("http://127.0.0.1:8080", url)
    for rel in ("question_packs/web.yaml", "mappings/generic.yaml", "config/block-exempt.example.txt"):
        text = text.replace(rel, str(ROOT / rel).replace("\\", "/"))
    p = tmp_path / "cfg.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def test_judge_cli_outputs_utf8_jsonl(tmp_path, llm_stub, capsysbinary):
    events = tmp_path / "e.jsonl"
    events.write_text(json.dumps({"id": "k1", "rule_id": "31103", "src_ip": "203.0.113.5",
                                  "url": "/검색?q=' OR 1=1--"}, ensure_ascii=False) + "\n", encoding="utf-8")
    assert main(["judge", "--config", str(write_cfg(tmp_path, llm_stub.url)), "--input", str(events)]) == 0
    line = capsysbinary.readouterr().out.decode("utf-8").strip()
    rec = json.loads(line)
    assert rec["event_id"] == "k1" and set(rec["probs"]) == {"attack", "success", "failed", "benign"}
    assert rec["verdict"] == "tp_success_suspect" and rec["ai_action"] == "none"
    assert "검색" in llm_stub.requests[0]["messages"][1]["content"]


def test_judge_cli_bad_json_line(tmp_path, llm_stub, capsys):
    events = tmp_path / "e.jsonl"
    events.write_text('{"id": "k1", "rule_id": "1"}\nnot json\n', encoding="utf-8")
    assert main(["judge", "--config", str(write_cfg(tmp_path, llm_stub.url)), "--input", str(events)]) == 2
    assert "line 2" in capsys.readouterr().err


def test_eval_cli_writes_report(tmp_path, llm_stub):
    ds = tmp_path / "d.jsonl"
    ds.write_text("\n".join(json.dumps({"id": f"d{i}", "rule_id": "1", "label": "tp_failed"})
                            for i in range(3)) + "\n", encoding="utf-8")
    report = tmp_path / "r.json"
    assert main(["eval", "--config", str(write_cfg(tmp_path, llm_stub.url)), "--dataset", str(ds),
                 "--report", str(report)]) == 0
    rep = json.loads(report.read_text(encoding="utf-8"))
    assert rep["n"] == 3 and len(rep["results"]) == 3 and rep["elapsed_s"] >= 0
    assert rep["results"][0]["label"] == "tp_failed" and rep["model"] == "unknown"


def test_eval_cli_rejects_bad_label(tmp_path, llm_stub, capsys):
    ds = tmp_path / "d.jsonl"
    ds.write_text(json.dumps({"id": "x", "rule_id": "1", "label": "tp"}) + "\n", encoding="utf-8")
    assert main(["eval", "--config", str(write_cfg(tmp_path, llm_stub.url)), "--dataset", str(ds)]) == 2
    assert "line 1" in capsys.readouterr().err


def test_env_overrides_llm_url(tmp_path):
    from siem_with_llm.config import load_config
    cfg = load_config(write_cfg(tmp_path, "http://127.0.0.1:1"), env={"SIEM_WITH_LLM_URL": "http://127.0.0.1:2"})
    assert cfg.llm.base_url == "http://127.0.0.1:2" and cfg.policy.review_sample_rate == 0.02


def test_relative_paths_resolve_from_config_dir():
    from siem_with_llm.config import load_config
    cfg = load_config(ROOT / "config.example.yaml", env={})
    assert cfg.question_pack == ROOT / "question_packs" / "web.yaml" and cfg.question_pack.exists()
    assert cfg.llm.api_key_env == "SIEM_WITH_LLM_API_KEY"


def test_eval_mapping_override(tmp_path, llm_stub, capsys):
    labels = {"accesslog.json": "fp", "modsec-audit.json": "tp_failed", "nginx-error.json": "fp"}
    ds = tmp_path / "w.jsonl"
    fixtures = ROOT / "tests" / "fixtures" / "wazuh"
    rows = []
    for i, (name, label) in enumerate(labels.items()):
        raw = json.loads((fixtures / name).read_text(encoding="utf-8"))
        rows.append(json.dumps(dict(raw, id=f"w{i}", label=label)))
    ds.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert main(["eval", "--config", str(write_cfg(tmp_path, llm_stub.url)), "--dataset", str(ds),
                 "--mapping", str(ROOT / "mappings" / "wazuh.yaml")]) == 0
    assert "alerts: 3" in capsys.readouterr().out
    assert "rule=100101" in "".join(r["messages"][1]["content"] for r in llm_stub.requests)


def test_newer_database_is_a_clean_error(tmp_path, llm_stub, capsys):
    import sqlite3

    cfg = write_cfg(tmp_path, llm_stub.url)
    db = tmp_path / "siem-with-llm.db"
    con = sqlite3.connect(db)
    con.execute("PRAGMA user_version = 99")
    con.commit()
    con.close()
    assert main(["modes", "list", "--config", str(cfg)]) == 2
    assert "newer version of siem-with-llm" in capsys.readouterr().err


def test_judge_picks_the_only_source(tmp_path, llm_stub, capsys):
    events = tmp_path / "e.jsonl"
    events.write_text(json.dumps({"id": "k1", "rule_id": "31103"}) + "\n", encoding="utf-8")
    assert main(["judge", "--config", str(write_cfg(tmp_path, llm_stub.url)), "--input", str(events)]) == 0
    assert json.loads(capsys.readouterr().out)["event_id"] == "k1"


def _two_source_cfg(tmp_path, url):
    p = write_cfg(tmp_path, url)
    wazuh = (ROOT / "mappings/wazuh.yaml").as_posix()
    text = p.read_text(encoding="utf-8").replace("sources:", f"sources:\n  wazuh: {wazuh}", 1)
    p.write_text(text, encoding="utf-8")
    return p


def test_judge_needs_source_when_several(tmp_path, llm_stub, capsys):
    events = tmp_path / "e.jsonl"
    events.write_text(json.dumps({"id": "k1", "rule_id": "31103"}) + "\n", encoding="utf-8")
    cfg = _two_source_cfg(tmp_path, llm_stub.url)
    assert main(["judge", "--config", str(cfg), "--input", str(events)]) == 2
    assert "--source" in capsys.readouterr().err
    assert main(["judge", "--config", str(cfg), "--input", str(events), "--source", "generic"]) == 0
    assert main(["judge", "--config", str(cfg), "--input", str(events), "--source", "nope"]) == 2
    assert "unknown source" in capsys.readouterr().err


def test_source_and_mapping_together_is_an_error(tmp_path, llm_stub, capsys):
    data = tmp_path / "d.jsonl"
    data.write_text(json.dumps({"id": "k1", "rule_id": "31103", "label": "fp"}) + "\n", encoding="utf-8")
    cfg = _two_source_cfg(tmp_path, llm_stub.url)
    mapping = str(ROOT / "mappings/generic.yaml")
    assert main(["eval", "--config", str(cfg), "--dataset", str(data), "--source", "generic",
                 "--mapping", mapping]) == 2
    assert "not both" in capsys.readouterr().err
