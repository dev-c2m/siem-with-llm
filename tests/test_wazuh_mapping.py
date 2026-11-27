import ipaddress
import json
import re
from pathlib import Path

import pytest

from siem_with_llm.mapping import load_mapping, normalize
from siem_with_llm.models import Enrichment
from siem_with_llm.prompt import render_alert

ROOT = Path(__file__).parents[1]
WAZUH = ROOT / "mappings" / "wazuh.yaml"
FIXTURES = ROOT / "tests" / "fixtures" / "wazuh"
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("name,rule,src,url,status", [
    ("accesslog.json", "31103", "192.0.2.10", "/dvwa/vulnerabilities/xss_r/?name=student%20union%20select%20committee", 403),
    ("modsec-audit.json", "100101", "192.0.2.10", "/dvwa/?id=1'%20OR%201=1--", 403),
    ("nginx-error.json", "31333", "192.0.2.10", None, None),
])
def test_wazuh_shapes_normalize(name, rule, src, url, status):
    a = normalize(fixture(name), load_mapping(WAZUH))
    assert (a.rule_id, a.src_ip, a.url, a.status) == (rule, src, url, status)
    assert a.timestamp.tzinfo is not None and a.log and a.asset == "web01"


def test_modsec_fields():
    a = normalize(fixture("modsec-audit.json"), load_mapping(WAZUH))
    assert (a.method, a.user_agent, a.resp_bytes, a.device_action) == ("GET", "curl/8.22.0", 162, "403")


def test_wazuh_description_is_untrusted():
    a = normalize(fixture("modsec-audit.json"), load_mapping(WAZUH))
    trusted, untrusted = render_alert(a, Enrichment(None, 1, False)).split("<untrusted_attacker_controlled>")
    assert "OR%201=1" not in trusted and "OR%201=1" in untrusted


def _rendered_log(name):
    text = render_alert(normalize(fixture(name), load_mapping(WAZUH)), Enrichment(None, 1, False))
    return next(ln for ln in text.splitlines() if ln.startswith("log="))


def test_modsec_log_is_condensed_to_rule_messages():
    log = _rendered_log("modsec-audit.json")
    assert log.startswith('log="http_code=403 ') and "Host header is a numeric IP address" in log
    assert "client_ip" not in log and "producer" not in log and "truncated" not in log


def test_access_log_is_condensed_to_size_and_user_agent():
    assert _rendered_log("accesslog.json") == 'log="size=162 ua=curl/8.21.0"'


def test_error_log_is_kept_whole():
    assert "Inbound Anomaly Score Exceeded" in _rendered_log("nginx-error.json")


def test_fixtures_use_documentation_ips():
    for p in FIXTURES.glob("*.json"):
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", p.read_text(encoding="utf-8")):
            assert any(ipaddress.ip_address(ip) in n for n in DOC_NETS), (p.name, ip)


def test_wazuh_event_id_names_the_manager():
    # Alert ids are only unique within one manager; a cluster has several.
    raw = fixture("accesslog.json")
    assert normalize(raw, load_mapping(WAZUH)).event_id == f"{raw['id']}@{raw['manager']['name']}"
