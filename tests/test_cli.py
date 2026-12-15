import json
from pathlib import Path

from siem_with_llm.cli import main

ROOT = Path(__file__).parents[1]


def write_cfg(tmp_path, url, batch_questions=True):
    text = (ROOT / "config.example.yaml").read_text(encoding="utf-8")
    text = text.replace("http://127.0.0.1:8080", url)
    if not batch_questions:
        assert "  batch_questions: true " in text
        text = text.replace("  batch_questions: true ", "  batch_questions: false ")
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
    assert rec["policy_rule"] == "attack_success" and rec["reason"].endswith(" -> tp_success_suspect")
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


def _sections(out):
    """'=== title ===' blocks of `mapping test` output: title -> text up to the next block."""
    blocks, title = {}, None
    for line in out.splitlines():
        if line.startswith("=== ") and line.endswith(" ==="):
            title = line[4:-4]
            blocks[title] = []
        elif title is not None:
            blocks[title].append(line)
    return {t: "\n".join(lines) for t, lines in blocks.items()}


def _alert_file(tmp_path, *alerts):
    p = tmp_path / "alert.jsonl"
    p.write_text("\n".join(json.dumps(a, ensure_ascii=False) for a in alerts) + "\n", encoding="utf-8")
    return p


GENERIC_ALERT = {"id": "m1", "rule_id": "31103", "level": 7, "src_ip": "203.0.113.5", "method": "GET",
                 "url": "/search?q=' OR 1=1--", "status": 200}


def test_mapping_test_shows_fields_and_prompts(tmp_path, capsys):
    cfg = write_cfg(tmp_path, "http://127.0.0.1:9", batch_questions=False)
    assert main(["mapping", "test", "--config", str(cfg), str(_alert_file(tmp_path, GENERIC_ALERT))]) == 0
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert lines[0] == "Alert 1 (line 1), mapping generic.yaml, source_siem generic"
    assert "  event_id        m1" in lines and "  rule_id         31103" in lines
    assert "  url             /search?q=' OR 1=1--  (untrusted)" in lines
    assert "  dst             -  (not found: dst)" in lines
    assert "  log             -  (not in the mapping)" in lines
    assert "  src_alerts      1  (counted in this file; the service counts its queue)" in lines
    blocks = _sections(out)
    assert list(blocks) == ["system", "user, question attack", "user, question success",
                            "user, question failed", "user, question benign"]
    assert blocks["user, question attack"].startswith("<alert>\nrule=31103 level=7")
    assert "\n\nQuestion: " in blocks["user, question attack"]


def test_mapping_test_shows_one_prompt_when_questions_are_batched(tmp_path, capsys):
    cfg = write_cfg(tmp_path, "http://127.0.0.1:9")
    assert main(["mapping", "test", "--config", str(cfg), str(_alert_file(tmp_path, GENERIC_ALERT))]) == 0
    blocks = _sections(capsys.readouterr().out)
    assert list(blocks) == ["system", "user, all questions"]
    user = blocks["user, all questions"]
    assert user.startswith("<alert>\nrule=31103 level=7")
    assert "\n1. attack: " in user and "\n4. benign: " in user
    assert user.endswith("in the order above (attack, success, failed, benign), nothing else.")


def test_mapping_test_prompts_match_what_the_judge_sends(tmp_path, llm_stub, capsys):
    from siem_with_llm.questions import load_pack

    cfg = write_cfg(tmp_path, llm_stub.url, batch_questions=False)
    alerts = _alert_file(tmp_path, GENERIC_ALERT)
    assert main(["mapping", "test", "--config", str(cfg), str(alerts)]) == 0
    blocks = _sections(capsys.readouterr().out)
    assert llm_stub.requests == []
    assert main(["judge", "--config", str(cfg), "--input", str(alerts)]) == 0
    pack = load_pack(ROOT / "question_packs" / "web.yaml")
    sent = {next(q.key for q in pack.questions if r["messages"][1]["content"].endswith(q.text)): r["messages"]
            for r in llm_stub.requests}
    assert set(sent) == {"attack", "success", "failed", "benign"}
    for key, messages in sent.items():
        assert messages[0] == {"role": "system", "content": blocks["system"]}
        assert messages[1] == {"role": "user", "content": blocks[f"user, question {key}"]}


def test_mapping_test_batched_prompt_matches_what_the_judge_sends(tmp_path, llm_stub, capsys):
    cfg = write_cfg(tmp_path, llm_stub.url)
    alerts = _alert_file(tmp_path, GENERIC_ALERT)
    assert main(["mapping", "test", "--config", str(cfg), str(alerts)]) == 0
    blocks = _sections(capsys.readouterr().out)
    assert main(["judge", "--config", str(cfg), "--input", str(alerts)]) == 0
    assert len(llm_stub.requests) == 1
    assert llm_stub.requests[0]["messages"] == [{"role": "system", "content": blocks["system"]},
                                                {"role": "user", "content": blocks["user, all questions"]}]


def test_mapping_test_blocked_alert_skips_failed(tmp_path, capsys):
    cfg = write_cfg(tmp_path, "http://127.0.0.1:9")
    alert = dict(GENERIC_ALERT, device_action="deny")
    assert main(["mapping", "test", "--config", str(cfg), str(_alert_file(tmp_path, alert))]) == 0
    out = capsys.readouterr().out
    assert "  blocked         yes (device_action deny is in policy.blocked_actions); not asked: failed" in out
    assert "failed" not in _sections(out)["user, all questions"]
    cfg = write_cfg(tmp_path, "http://127.0.0.1:9", batch_questions=False)
    assert main(["mapping", "test", "--config", str(cfg), str(_alert_file(tmp_path, alert))]) == 0
    assert "user, question failed" not in _sections(capsys.readouterr().out)


def test_mapping_test_wazuh_fixture_with_mapping_flag(tmp_path, capsys):
    cfg = write_cfg(tmp_path, "http://127.0.0.1:9")
    fixture = ROOT / "tests" / "fixtures" / "wazuh" / "modsec-audit.json"  # one pretty-printed JSON object
    assert main(["mapping", "test", "--config", str(cfg), "--mapping", str(ROOT / "mappings" / "wazuh.yaml"),
                 str(fixture)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("Alert 1 (line 1), mapping wazuh.yaml, source_siem wazuh\n")
    assert "  event_id        1793610121.211574@wazuh\n" in out
    assert "  src_ip          192.0.2.10\n" in out
    assert "  blocked         yes (device_action 403 is in policy.blocked_actions); not asked: failed" in out


def test_mapping_test_jsonl_and_mapping_error_line(tmp_path, capsys):
    cfg = write_cfg(tmp_path, "http://127.0.0.1:9")
    two = _alert_file(tmp_path, GENERIC_ALERT, dict(GENERIC_ALERT, id="m2"))
    assert main(["mapping", "test", "--config", str(cfg), str(two)]) == 0
    out = capsys.readouterr().out
    assert "Alert 2 (line 2), mapping generic.yaml, source_siem generic" in out
    assert "  src_alerts      2  (counted in this file; the service counts its queue)" in out
    bad = _alert_file(tmp_path, GENERIC_ALERT, {"id": "m3"})
    assert main(["mapping", "test", "--config", str(cfg), str(bad)]) == 2
    assert "line 2: no rule_id" in capsys.readouterr().err
    bad.write_text("\n", encoding="utf-8")
    assert main(["mapping", "test", "--config", str(cfg), str(bad)]) == 2
    assert "no alerts" in capsys.readouterr().err
