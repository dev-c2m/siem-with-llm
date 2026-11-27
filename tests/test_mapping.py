from datetime import datetime, timezone
from pathlib import Path

import pytest

from siem_with_llm.mapping import Mapping, MappingError, load_mapping, normalize

GENERIC = Path(__file__).parents[1] / "mappings" / "generic.yaml"


def test_generic_mapping_normalizes_flat_event():
    m = load_mapping(GENERIC)
    a = normalize({"id": "a1", "rule_id": 31103, "level": 7, "src_ip": "203.0.113.10",
                   "url": "/x?id=1'", "status": 403, "resp_bytes": 312}, m)
    assert a.event_id == "a1" and a.source_siem == "generic"
    assert a.rule_id == "31103" and a.level == 7 and a.status == 403
    assert a.untrusted_fields == ("method", "url", "user_agent")


def test_dotted_paths():
    m = Mapping(name="t", source_siem="wazuh", event_id="id",
                fields={"rule_id": "rule.id", "src_ip": "data.srcip"}, untrusted=())
    a = normalize({"id": "e1", "rule": {"id": "5710"}, "data": {"srcip": "192.0.2.1"}}, m)
    assert a.rule_id == "5710" and a.src_ip == "192.0.2.1"


def test_coercion_and_missing():
    m = load_mapping(GENERIC)
    a = normalize({"id": "a2", "rule_id": "1", "status": "403", "level": "x",
                   "timestamp": "2026-11-18T01:02:03Z"}, m)
    assert a.status == 403 and a.level is None and a.resp_bytes is None
    assert a.timestamp.tzinfo is not None and a.timestamp.hour == 1


def test_integral_floats_are_ints():
    m = load_mapping(GENERIC)
    a = normalize({"id": "a3", "rule_id": "1", "resp_bytes": 1234.0, "status": "200.0", "level": 7.5}, m)
    assert (a.resp_bytes, a.status, a.level) == (1234, 200, None)


def test_fallback_paths():
    m = Mapping(name="t", source_siem="wazuh", event_id="id",
                fields={"rule_id": "rule.id", "src_ip": ["data.srcip", "data.transaction.client_ip"]}, untrusted=())
    a = normalize({"id": "e1", "rule": {"id": "1"}, "data": {"transaction": {"client_ip": "192.0.2.7"}}}, m)
    b = normalize({"id": "e2", "rule": {"id": "1"},
                   "data": {"srcip": "192.0.2.8", "transaction": {"client_ip": "192.0.2.9"}}}, m)
    assert (a.src_ip, b.src_ip) == ("192.0.2.7", "192.0.2.8")


def test_fallback_paths_from_yaml(tmp_path):
    p = tmp_path / "m.yaml"
    head = "name: t\nsource_siem: x\nevent_id: id\nfields:\n"
    p.write_text(head + "  rule_id: [rule.id, rid]\n", encoding="utf-8")
    assert normalize({"id": "e", "rid": 5}, load_mapping(p)).rule_id == "5"
    p.write_text(head + "  rule_id: [rule.id, 3]\n", encoding="utf-8")
    with pytest.raises(MappingError, match="rule_id"):
        load_mapping(p)


def test_timestamp_without_colon_offset():
    m = load_mapping(GENERIC)
    a = normalize({"id": "a", "rule_id": "1", "timestamp": "2026-11-02T09:00:25.584+0000"}, m)
    assert a.timestamp == datetime(2026, 11, 2, 9, 0, 25, 584000, tzinfo=timezone.utc)


def test_bad_mapping_file_raises(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_text("name: x\nsource_siem: x\nevent_id: id\nfields:\n  rule_id: r\n  src_addr: s\n",
                 encoding="utf-8")
    with pytest.raises(MappingError, match="src_addr"):
        load_mapping(p)


def test_missing_event_id_or_rule_id_raises():
    m = load_mapping(GENERIC)
    with pytest.raises(MappingError, match="event_id"):
        normalize({"rule_id": "1"}, m)
    with pytest.raises(MappingError, match="rule_id"):
        normalize({"id": "a3"}, m)


def test_event_id_scope_is_appended_when_present():
    m = Mapping(name="t", source_siem="wazuh", event_id="id", fields={"rule_id": "rule.id"}, untrusted=(),
                event_id_scope=("manager.name",))
    assert normalize({"id": "e1", "rule": {"id": "1"}, "manager": {"name": "node-2"}}, m).event_id == "e1@node-2"
    assert normalize({"id": "e1", "rule": {"id": "1"}}, m).event_id == "e1"


def test_event_id_scope_paths_are_checked(tmp_path):
    p = tmp_path / "m.yaml"
    p.write_text("name: t\nsource_siem: x\nevent_id: id\nevent_id_scope: ['']\nfields: {rule_id: r}\n",
                 encoding="utf-8")
    with pytest.raises(MappingError, match="event_id_scope"):
        load_mapping(p)
