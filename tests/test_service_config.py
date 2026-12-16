import json
from pathlib import Path

import pytest

from siem_with_llm.config import ConfigError, check_bind_security, load_config

ROOT = Path(__file__).parents[1]


def test_example_service_section():
    cfg = load_config(ROOT / "config.example.yaml", env={})
    assert (cfg.service.host, cfg.service.port) == ("127.0.0.1", 8787)
    assert cfg.service.db_path == ROOT / "siem-with-llm.db"
    assert cfg.sources == {"generic": ROOT / "mappings" / "generic.yaml"}
    assert cfg.outputs[0] == {"type": "jsonl", "path": str(ROOT / "output" / "judgments.jsonl")}
    assert cfg.promotion.min_samples == 500 and cfg.pinned_observe == frozenset()


def test_minimal_config_gets_defaults(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("llm: {base_url: 'http://127.0.0.1:8080'}\nquestion_pack: q.yaml\nsources: {generic: m.yaml}\n", encoding="utf-8")
    cfg = load_config(p, env={})
    assert cfg.sources == {"generic": tmp_path / "m.yaml"} and cfg.service.db_path == tmp_path / "siem-with-llm.db"
    assert cfg.outputs[0]["path"] == str(tmp_path / "output" / "judgments.jsonl")


def test_pinned_and_bad_pinned(tmp_path):
    p = tmp_path / "c.yaml"
    base = "llm: {base_url: 'http://127.0.0.1:8080'}\nquestion_pack: q.yaml\nsources: {generic: m.yaml, wazuh: w.yaml}\n"
    p.write_text(base + "pinned_observe: ['generic:100', 'wazuh:5710']\n", encoding="utf-8")
    assert load_config(p, env={}).pinned_observe == frozenset({("generic", "100"), ("wazuh", "5710")})
    p.write_text(base + "pinned_observe: ['nocolon']\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="pinned_observe"):
        load_config(p, env={})


def test_remote_bind_requires_key(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("llm: {base_url: 'http://127.0.0.1:8080'}\nquestion_pack: q.yaml\nsources: {generic: m.yaml}\n"
                 "service: {host: 0.0.0.0}\n", encoding="utf-8")
    svc = load_config(p, env={}).service
    with pytest.raises(ConfigError, match="API key"):
        check_bind_security(svc, env={})
    check_bind_security(svc, env={"SIEM_WITH_LLM_INGEST_KEY": "k" * 24})
    check_bind_security(load_config(ROOT / "config.example.yaml", env={}).service, env={})


def _cfg(tmp_path, outputs):
    p = tmp_path / "c.yaml"
    p.write_text("llm: {base_url: 'http://127.0.0.1:8080'}\nquestion_pack: q.yaml\nsources: {generic: m.yaml}\n"
                 f"outputs: {outputs}\n", encoding="utf-8")
    return load_config(p, env={})


def test_wazuh_indexer_output_validation(tmp_path):
    cfg = _cfg(tmp_path, "[{type: wazuh_indexer, url: 'https://127.0.0.1:9201', username: svc, ca_cert: ca.pem}]")
    assert cfg.outputs[0]["ca_cert"] == str(tmp_path / "ca.pem")
    with pytest.raises(ConfigError, match="username"):
        _cfg(tmp_path, "[{type: wazuh_indexer, url: 'https://127.0.0.1:9201'}]")
    with pytest.raises(ConfigError, match="https"):
        _cfg(tmp_path, "[{type: wazuh_indexer, url: 'ftp://x', username: svc}]")


def test_two_outputs_to_one_indexer_are_rejected(tmp_path):
    # They would share one database queue, and each would write the other's judgments and labels.
    one = "{type: wazuh_indexer, url: 'https://127.0.0.1:9201', username: svc, sources: [generic]}"
    other = "{type: wazuh_indexer, url: 'https://127.0.0.1:9201/', username: svc2, write_to_alert: false}"
    with pytest.raises(ConfigError, match=r"outputs\[1\]: outputs\[0\] already writes"):
        _cfg(tmp_path, f"[{one}, {other}]")
    assert len(_cfg(tmp_path, f"[{one}, {other.replace('9201', '9202')}]").outputs) == 2
    with pytest.raises(ConfigError, match="(?i)port"):
        _cfg(tmp_path, "[{type: wazuh_indexer, url: 'https://127.0.0.1:x', username: svc}]")


def test_wazuh_indexer_rejects_password_in_file(tmp_path):
    with pytest.raises(ConfigError, match="password_env"):
        _cfg(tmp_path, "[{type: wazuh_indexer, url: 'https://127.0.0.1:9201', username: svc, password: x}]")


def test_wazuh_indexer_sources(tmp_path):
    p = tmp_path / "c.yaml"
    base = ("llm: {base_url: 'http://127.0.0.1:8080'}\nquestion_pack: q.yaml\n"
            "sources: {generic: g.yaml, wazuh: w.yaml}\n")
    out = "outputs: [{type: wazuh_indexer, url: 'https://127.0.0.1:9201', username: svc, sources: %s}]\n"
    p.write_text(base + out % "[wazuh]", encoding="utf-8")
    assert load_config(p, env={}).outputs[0]["sources"] == ["wazuh"]
    p.write_text(base + out % "[nope]", encoding="utf-8")
    with pytest.raises(ConfigError, match="nope"):
        load_config(p, env={})
    p.write_text(base + out % "wazuh", encoding="utf-8")
    with pytest.raises(ConfigError, match="list"):
        load_config(p, env={})


def test_indexer_defaults_to_wazuh_sources():
    from siem_with_llm.mapping import load_mapping
    from siem_with_llm.service import with_indexer_sources
    mappings = {"generic": load_mapping(ROOT / "mappings" / "generic.yaml"),
                "wz": load_mapping(ROOT / "mappings" / "wazuh.yaml")}
    outputs = ({"type": "jsonl", "path": "x"}, {"type": "wazuh_indexer", "url": "https://h", "username": "u"},
               {"type": "wazuh_indexer", "url": "https://h", "username": "u", "sources": ["generic"]})
    got = with_indexer_sources(outputs, mappings)
    assert got[0] == outputs[0] and got[1]["sources"] == ["wz"] and got[2]["sources"] == ["generic"]


def test_verdict_labels(tmp_path):
    from siem_with_llm.models import DEFAULT_VERDICT_LABELS
    p = tmp_path / "c.yaml"
    base = "llm: {base_url: 'http://127.0.0.1:8080'}\nquestion_pack: q.yaml\nsources: {generic: m.yaml}\n"
    p.write_text(base, encoding="utf-8")
    assert load_config(p, env={}).verdict_labels == DEFAULT_VERDICT_LABELS
    p.write_text(base + "verdict_labels: {fp: 'not an attack'}\n", encoding="utf-8")
    labels = load_config(p, env={}).verdict_labels
    assert labels["fp"] == "not an attack" and labels["tp_failed"] == DEFAULT_VERDICT_LABELS["tp_failed"]
    for bad, match in (("{nope: x}", "nope"), ("{fp: ''}", "fp"), ("[fp]", "verdict_labels")):
        p.write_text(base + f"verdict_labels: {bad}\n", encoding="utf-8")
        with pytest.raises(ConfigError, match=match):
            load_config(p, env={})


def test_policy_threshold_out_of_range(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("llm: {base_url: 'http://127.0.0.1:8080'}\nquestion_pack: q.yaml\nsources: {generic: m.yaml}\n"
                 "policy: {t_failed: 1.5}\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="t_failed"):
        load_config(p, env={})


@pytest.mark.parametrize("value", ["'0.9'", "true", "null", "[0.9]"])
def test_policy_threshold_that_is_not_a_number_is_rejected(tmp_path, value):
    with pytest.raises(ConfigError, match="invalid 'policy': fp_min_confidence must be a number between 0 and 1"):
        _load(tmp_path, f"policy: {{fp_min_confidence: {value}}}\n")


@pytest.mark.parametrize("extra, match", [
    ("service: {port: '8787'}\n", "service.port must be a whole number from 0 to 65535, got '8787'"),
    ("service: {port: true}\n", "service.port"),
    ("service: {port: 70000}\n", "service.port"),
    ("service: {max_queue: 0}\n", "service.max_queue must be a whole number of at least 1"),
    ("service: {max_age_s: 1.5}\n", "service.max_age_s"),
    ("service: {retention_days: -1}\n", "service.retention_days"),
    ("service: {host: 8080}\n", "service.host"),
    ("enrich: {src_window_s: abc}\n", "enrich.src_window_s"),
    ("llm: {base_url: 'http://127.0.0.1:8080', timeout_s: '30'}\n", "llm.timeout_s"),
    ("llm: {base_url: 'http://127.0.0.1:8080', timeout_s: 0}\n", "llm.timeout_s"),
    ("llm: {base_url: 'http://127.0.0.1:8080', timeout_s: .inf}\n", "llm.timeout_s"),
    ("llm: {base_url: 'http://127.0.0.1:8080', top_logprobs: 1}\n", "llm.top_logprobs"),
    ("llm: {base_url: 'http://127.0.0.1:8080', batch_questions: 'yes'}\n", "llm.batch_questions"),
    ("llm: {base_url: 'http://127.0.0.1:8080', batch_questions: 1}\n", "llm.batch_questions"),
])
def test_setting_of_the_wrong_type_is_rejected(tmp_path, extra, match):
    with pytest.raises(ConfigError, match=match):
        _load(tmp_path, extra)


def test_whole_number_settings_load(tmp_path):
    cfg = _load(tmp_path, "service: {port: 0, retention_days: 0}\nenrich: {src_window_s: 0}\n")
    assert (cfg.service.port, cfg.service.retention_days, cfg.src_window_s) == (0, 0, 0)


def test_policy_blocked_actions(tmp_path):
    assert _load(tmp_path, "policy: {blocked_actions: [deny, 403]}\n").policy.blocked_actions == ("deny", "403")
    assert _load(tmp_path, "policy: {blocked_actions: }\n").policy.blocked_actions == ()
    for bad in ("'403'", "403", "{deny: 1}"):
        with pytest.raises(ConfigError, match="blocked_actions must be a list of strings"):
            _load(tmp_path, f"policy: {{blocked_actions: {bad}}}\n")


def test_fp_threshold_below_min_confidence_is_rejected(tmp_path):
    with pytest.raises(ConfigError, match="fp_min_confidence"):
        _load(tmp_path, "policy: {fp_min_confidence: 0.6}\n")


MINIMAL = "llm: {base_url: 'http://127.0.0.1:8080'}\nquestion_pack: q.yaml\nsources: {generic: m.yaml}\n"


def _load(tmp_path, extra):
    p = tmp_path / "c.yaml"
    p.write_text(MINIMAL + extra, encoding="utf-8")
    return load_config(p, env={})


@pytest.mark.parametrize("promotion, needle", [
    ("{min_samples: '500'}", "min_samples"), ("{min_samples: 0}", "min_samples"),
    ("{min_samples: true}", "min_samples"), ("{min_fp_precision: 99}", "min_fp_precision"),
    ("{min_fp_precision: 'high'}", "min_fp_precision"),
    ("{max_missed_tp: -1}", "max_missed_tp"), ("{max_missed_tp: 1.5}", "max_missed_tp"),
])
def test_promotion_values_are_checked(tmp_path, promotion, needle):
    with pytest.raises(ConfigError, match=needle):
        _load(tmp_path, f"promotion: {promotion}\n")


def test_pinned_observe_source_must_exist(tmp_path):
    with pytest.raises(ConfigError, match="wauzh"):
        _load(tmp_path, "pinned_observe: ['wauzh:31103']\n")


def test_top_level_mapping_is_rejected(tmp_path):
    # the old example config had both; the message must say to delete 'mapping', not to add sources
    with pytest.raises(ConfigError, match="remove 'mapping'.*sources"):
        _load(tmp_path, "mapping: m.yaml\n")


def test_batch_size_is_rejected(tmp_path):
    with pytest.raises(ConfigError, match="batch_size was removed.*llm.concurrency"):
        _load(tmp_path, "service: {batch_size: 8}\n")


def test_config_needs_sources(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("llm: {base_url: 'http://127.0.0.1:8080'}\nquestion_pack: q.yaml\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="sources"):
        load_config(p, env={})


def test_concurrency_defaults_to_auto(tmp_path):
    assert _load(tmp_path, "").llm.concurrency == "auto"


@pytest.mark.parametrize("value", ["fast", 0, -1, 1.5, True])
def test_concurrency_must_be_auto_or_positive(tmp_path, value):
    p = tmp_path / "c.yaml"
    p.write_text(f"llm: {{base_url: 'http://127.0.0.1:8080', concurrency: {json.dumps(value)}}}\n"
                 "question_pack: q.yaml\nsources: {generic: m.yaml}\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="concurrency"):
        load_config(p, env={})


def test_retention_days_default_and_value(tmp_path):
    assert _load(tmp_path, "").service.retention_days == 0
    assert _load(tmp_path, "service: {retention_days: 90}\n").service.retention_days == 90


@pytest.mark.parametrize("value", ["-1", "1.5", "'30'", "true"])
def test_retention_days_must_be_whole_and_not_negative(tmp_path, value):
    with pytest.raises(ConfigError, match="retention_days"):
        _load(tmp_path, f"service: {{retention_days: {value}}}\n")


def test_questions_are_batched_unless_turned_off(tmp_path):
    assert _load(tmp_path, "").llm.batch_questions is True
    assert _load(tmp_path, "llm: {base_url: 'http://127.0.0.1:8080', batch_questions: false}\n").llm.batch_questions \
        is False


def test_build_judge_follows_batch_questions(tmp_path):
    from siem_with_llm.service import build_judge

    (tmp_path / "q.yaml").write_text((ROOT / "question_packs" / "web.yaml").read_text(encoding="utf-8"),
                                     encoding="utf-8")
    off = _load(tmp_path, "llm: {base_url: 'http://127.0.0.1:9', batch_questions: false, concurrency: 1}\n")
    on = _load(tmp_path, "llm: {base_url: 'http://127.0.0.1:9', concurrency: 1}\n")
    assert build_judge(off).batch_questions is False and build_judge(on).batch_questions is True


MINIMAL = "llm: {base_url: 'http://127.0.0.1:8080'}\nquestion_pack: q.yaml\nsources: {generic: m.yaml}\n"


@pytest.mark.parametrize("extra, match", [
    ("polcy: {t_attack: 0.9}\n", r"unknown keys in the config file: polcy \(expected: .*policy"),
    ("enrich: {src_window: 60}\n", r"unknown keys in 'enrich': src_window"),
    ("outputs: [{type: jsonl, path: o.jsonl, sources: [generic]}]\n", r"outputs\[0\]: unknown keys for jsonl: sources"),
    ("outputs: [{type: syslog, host: 192.0.2.50, proto: tcp}]\n", r"outputs\[0\]: unknown keys for syslog: proto"),
])
def test_misspelled_keys_are_rejected(tmp_path, extra, match):
    # A misspelled section used to be ignored, so its settings silently fell back to the defaults.
    p = tmp_path / "c.yaml"
    p.write_text(MINIMAL + extra, encoding="utf-8")
    with pytest.raises(ConfigError, match=match):
        load_config(p, env={})


def test_every_top_level_key_is_accepted(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text(MINIMAL + "block_exempt_cidrs_file: b.txt\nenrich: {src_window_s: 60}\npolicy: {}\nservice: {}\n"
                 "outputs: [{type: jsonl, path: o.jsonl}, {type: syslog, host: 192.0.2.50, port: 514, protocol: tcp}]\n"
                 "promotion: {}\npinned_observe: []\nverdict_labels: {fp: FP}\n", encoding="utf-8")
    cfg = load_config(p, env={})
    assert cfg.src_window_s == 60 and len(cfg.outputs) == 2


def test_old_mapping_key_still_gets_its_own_message(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text(MINIMAL + "mapping: m.yaml\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="replaced by 'sources'"):
        load_config(p, env={})
