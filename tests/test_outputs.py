import errno
import json
import socket
import dataclasses
from datetime import datetime, timedelta, timezone

import pytest

from siem_with_llm.outputs import (FeedbackTarget, JsonlSink, SyslogSink, ai_fields, build_sinks, feedback_targets,
                                   indexer_sink_name, output_record)
from siem_with_llm.store import JudgmentRecord

T0 = datetime(2026, 11, 18, tzinfo=timezone.utc)
REC = JudgmentRecord("generic", "e1", "31103", "tp_failed", 0.987654, "none", 72, "observe",
                     {"attack": 0.987654, "success": None}, "qwen", 310.0, T0)


def test_output_record_fields():
    r = output_record(REC)
    assert set(r) == {"event_id", "source", "rule_id", "verdict", "confidence", "ai_action", "risk_score",
                      "mode", "probs", "model", "judged_at", "verdict_label", "alert_time", "policy_rule",
                      "reason", "feedback_key"}
    assert r["judged_at"] == "2026-11-18T00:00:00Z" and r["confidence"] == 0.9877 and r["probs"]["success"] is None
    assert r["policy_rule"] is None and r["reason"] is None  # a judgment saved before reasons existed


def test_output_record_has_the_feedback_key():
    assert output_record(REC)["feedback_key"] == "generic:e1"
    scoped = dataclasses.replace(REC, source="wazuh", event_id="1793610025.112971@node-1")
    assert output_record(scoped)["feedback_key"] == "wazuh:1793610025.112971@node-1"
    assert ai_fields(output_record(REC))["feedback_key"] == "generic:e1"  # reaches the alert as ai.feedback_key


def test_feedback_targets_are_alert_writing_indexer_outputs():
    from siem_with_llm.wazuh_indexer import WazuhIndexerSink
    specs = [{"type": "jsonl", "path": "j.jsonl"},
             {"type": "wazuh_indexer", "url": "https://192.0.2.10:9200", "username": "u", "sources": ["wazuh"]},
             {"type": "wazuh_indexer", "url": "https://192.0.2.11", "username": "u", "write_to_alert": False}]
    assert feedback_targets(specs) == [FeedbackTarget("wazuh_indexer:192.0.2.10:9200", frozenset({"wazuh"}))]
    # The outbox rows must carry the name the running sink loads them by.
    sink = WazuhIndexerSink("https://192.0.2.10:9200", "u", "pw", start_thread=False)
    assert indexer_sink_name("https://192.0.2.10:9200") == sink.name
    assert FeedbackTarget("x", None).wants("any") and not FeedbackTarget("x", frozenset({"a"})).wants("b")


def test_output_record_carries_the_reason():
    r = output_record(dataclasses.replace(REC, policy_rule="attack_not_success",
                                          reason="attack 0.99 >= 0.50, success 0.00 < 0.50 -> tp_failed"))
    assert r["policy_rule"] == "attack_not_success"
    assert r["reason"] == "attack 0.99 >= 0.50, success 0.00 < 0.50 -> tp_failed"


def test_jsonl_sink_appends_utf8(tmp_path):
    sink = JsonlSink(tmp_path / "out" / "j.jsonl")
    sink.write({"event_id": "e1", "note": "한글"})
    sink.write({"event_id": "e2"})
    sink.close()
    lines = (tmp_path / "out" / "j.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["event_id"] for line in lines] == ["e1", "e2"] and "한글" in lines[0]


def test_syslog_udp():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(2)
    sink = SyslogSink("127.0.0.1", srv.getsockname()[1], "udp")
    sink.write(output_record(REC))
    sink.close()
    parts = srv.recv(65535).decode("utf-8").split(" ", 7)
    srv.close()
    assert parts[0] == "<134>1" and parts[3] == "siem-with-llm" and parts[5] == "judgment"
    assert json.loads(parts[7])["event_id"] == "e1"


def test_syslog_udp_resolves_once_and_backs_off(monkeypatch):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(2)
    real = socket.getaddrinfo
    calls = []

    def counting(*args, **kwargs):
        calls.append(args[0])
        return real(*args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", counting)
    sink = SyslogSink("127.0.0.1", srv.getsockname()[1], "udp")
    for _ in range(3):
        sink.write({"event_id": "e1"})
    sink.close()
    assert srv.recv(65535).startswith(b"<134>1 ") and calls == ["127.0.0.1"]
    srv.close()

    def fail(*args, **kwargs):
        calls.append(args[0])
        raise socket.gaierror("name not known")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    calls.clear()
    bad = SyslogSink("siem.invalid", 514, "udp")
    for _ in range(3):
        with pytest.raises(OSError):
            bad.write({"event_id": "e1"})
    assert calls == ["siem.invalid"]


def _fake_getaddrinfo(monkeypatch, *addrs):
    """Resolve every name to `addrs` (IPv6 written with a colon), in that order."""
    def fake(host, port, family=0, type=0, proto=0, flags=0):
        return [(socket.AF_INET6, type, 0, "", (a, port, 0, 0)) if ":" in a else
                (socket.AF_INET, type, 0, "", (a, port)) for a in addrs]

    monkeypatch.setattr(socket, "getaddrinfo", fake)


def test_syslog_udp_prefers_ipv4_when_a_name_has_both(monkeypatch, caplog):
    # localhost often resolves to ::1 first; a receiver listening on IPv4 only would get nothing, with no error.
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(2)
    _fake_getaddrinfo(monkeypatch, "::1", "127.0.0.1")
    sink = SyslogSink("siem.example", srv.getsockname()[1], "udp")
    with caplog.at_level("INFO", logger="siem_with_llm.outputs"):
        sink.write({"event_id": "e1"})
    sink.close()
    assert srv.recv(65535).startswith(b"<134>1 ")
    srv.close()
    assert "sending to 127.0.0.1" in caplog.text and "::1" in caplog.text


def test_syslog_udp_moves_to_the_next_address_after_a_send_failure(monkeypatch):
    # An IPv6-only host must not keep picking the IPv4 address it cannot reach.
    _fake_getaddrinfo(monkeypatch, "2001:db8::1", "192.0.2.7")
    sent = []

    class FakeSocket:
        def __init__(self, family, kind):
            self.family = family

        def sendto(self, msg, addr):
            if self.family == socket.AF_INET:
                raise OSError(errno.ENETUNREACH, "Network is unreachable")
            sent.append(addr[0])

        def close(self):
            pass

    monkeypatch.setattr(socket, "socket", FakeSocket)
    sink = SyslogSink("syslog.example", 514, "udp")
    with pytest.raises(OSError):
        sink.write({"event_id": "e1"})
    for event_id in ("e2", "e3"):
        sink._retry_at = 0.0  # skip the back-off
        sink.write({"event_id": event_id})
    assert sent == ["2001:db8::1", "2001:db8::1"]


def test_syslog_addresses_order(monkeypatch):
    from siem_with_llm.outputs import syslog_addresses
    _fake_getaddrinfo(monkeypatch, "2001:db8::1", "192.0.2.7", "2001:db8::1", "198.51.100.7")
    assert syslog_addresses("h", 514, "udp") == ["192.0.2.7", "198.51.100.7", "2001:db8::1"]
    # TCP tries every address in the resolver's order (socket.create_connection), so the order is kept.
    assert syslog_addresses("h", 514, "tcp") == ["2001:db8::1", "192.0.2.7", "198.51.100.7"]
    _fake_getaddrinfo(monkeypatch, "2001:db8::1")
    assert syslog_addresses("h", 514, "udp") == ["2001:db8::1"]


def test_syslog_tcp_octet_counting():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(2)
    sink = SyslogSink("127.0.0.1", srv.getsockname()[1], "tcp")
    sink.write({"event_id": "e1"})
    conn, _ = srv.accept()
    conn.settimeout(2)
    data = conn.recv(65535)
    length, msg = data.split(b" ", 1)
    assert int(length) == len(msg) and msg.startswith(b"<134>1 ")
    sink.close()
    conn.close()
    srv.close()


def test_build_sinks(tmp_path):
    sinks = build_sinks([{"type": "jsonl", "path": str(tmp_path / "a.jsonl")},
                         {"type": "syslog", "host": "127.0.0.1", "port": 5514, "protocol": "udp"}])
    assert [s.name for s in sinks] == ["jsonl:a.jsonl", "syslog:127.0.0.1:5514/udp"]
    for s in sinks:
        s.close()
    with pytest.raises(ValueError, match="type"):
        build_sinks([{"type": "kafka"}])


def test_syslog_tcp_backs_off_after_connect_failure(monkeypatch):
    calls = []

    def refuse(addr, timeout=None):
        calls.append(timeout)
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(socket, "create_connection", refuse)
    sink = SyslogSink("127.0.0.1", 9, "tcp")
    for _ in range(3):
        with pytest.raises(OSError):
            sink.write({"event_id": "e1"})
    assert len(calls) == 1 and calls[0] <= 2


def test_build_wazuh_sink_needs_password_env():
    spec = {"type": "wazuh_indexer", "url": "https://127.0.0.1:9201", "username": "svc"}
    with pytest.raises(ValueError, match="SIEM_WITH_LLM_INDEXER_PASSWORD"):
        build_sinks([spec], env={})
    s = build_sinks([spec], env={"SIEM_WITH_LLM_INDEXER_PASSWORD": "x"})[0]
    assert s.name == "wazuh_indexer:127.0.0.1:9201"
    s.close()
    s = build_sinks([dict(spec, password_env="MY_PW", write_to_alert=False, max_wait_s=5)], env={"MY_PW": "x"})[0]
    assert s.write_to_alert is False and s.max_wait_s == 5
    s.close()


def test_verdict_label_default_and_custom():
    assert output_record(REC)["verdict_label"] == "True positive (attack failed)"
    labels = {"tp_failed": "custom failed"}
    assert output_record(REC, labels)["verdict_label"] == "custom failed"
    assert output_record(REC, {})["verdict_label"] == "tp_failed"  # no label: the verdict itself


@pytest.mark.parametrize("alert_time, expected", [
    (datetime(2026, 11, 18, 0, 30, tzinfo=timezone(timedelta(hours=9))), "2026-11-17T15:30:00Z"),
    (datetime(2026, 11, 18, 0, 30), "2026-11-18T00:30:00Z"),  # no offset: taken as UTC
    (None, None),
])
def test_output_record_alert_time_is_utc(alert_time, expected):
    assert output_record(dataclasses.replace(REC, alert_time=alert_time))["alert_time"] == expected


@pytest.mark.parametrize("when", [datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=9))),
                                  datetime(9999, 12, 31, 23, 0, tzinfo=timezone(timedelta(hours=-1)))])
def test_alert_time_outside_the_utc_range_is_dropped(when):
    assert output_record(dataclasses.replace(REC, alert_time=when))["alert_time"] is None
