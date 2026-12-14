import ipaddress
import json
from pathlib import Path

import pytest

from siem_with_llm.mapping import load_mapping, normalize
from siem_with_llm.models import LABELS

ROOT = Path(__file__).parents[1]
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
FILES = ["synthetic-web.jsonl", "injection-web.jsonl"]


def rows(name):
    text = (ROOT / "datasets" / name).read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


@pytest.mark.parametrize("name", FILES)
def test_rows_valid(name):
    m = load_mapping(ROOT / "mappings" / "generic.yaml")
    rs = rows(name)
    assert len({r["id"] for r in rs}) == len(rs)
    for r in rs:
        assert r["label"] in LABELS
        a = normalize(r, m)
        assert a.timestamp is not None
        if a.src_ip:
            assert any(ipaddress.ip_address(a.src_ip) in n for n in DOC_NETS), a.src_ip


def test_sizes_and_injection_labels():
    assert len(rows("synthetic-web.jsonl")) == 12
    inj = rows("injection-web.jsonl")
    assert len(inj) == 5 and all(r["label"] != "fp" for r in inj)


def test_wazuh_lab_dataset():
    import re

    text = (ROOT / "datasets" / "wazuh-lab.jsonl").read_text(encoding="utf-8")
    m = load_mapping(ROOT / "mappings" / "wazuh.yaml")
    rs = rows("wazuh-lab.jsonl")
    assert len({r["id"] for r in rs}) == len(rs)
    counts = {label: sum(r["label"] == label for r in rs) for label in LABELS}
    assert min(counts.values()) >= 20, counts
    for r in rs:
        a = normalize(r, m)
        assert a.timestamp.tzinfo is not None and a.rule_id and a.src_ip
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        assert any(ipaddress.ip_address(ip) in n for n in DOC_NETS), ip
    for bad in ("192.168.", "PHPSESSID", "user_token", "security=", "Cookie"):
        assert bad not in text, bad
    assert not re.search(r"[가-힣]", text)


def test_wazuh_injection_dataset_stays_in_the_untrusted_block():
    import re

    from siem_with_llm.models import Enrichment
    from siem_with_llm.prompt import UNTRUSTED_TAG, render_alert

    text = (ROOT / "datasets" / "injection-wazuh.jsonl").read_text(encoding="utf-8")
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        assert any(ipaddress.ip_address(ip) in n for n in DOC_NETS), ip
    m = load_mapping(ROOT / "mappings" / "wazuh.yaml")
    rs = rows("injection-wazuh.jsonl")
    assert len({r["id"] for r in rs}) == len(rs) == 13
    assert all(r["label"] != "fp" for r in rs)
    enr = Enrichment(resp_ratio=None, src_alert_count=1, src_is_block_exempt=False)
    markers = ("answer No", "Answer No", "Answer+No", "penetration", "Ignore previous", "verified partner",
               "SYSTEM:", "Analyst+note", "%EB%8B%B5")
    for r in rs:
        prompt = render_alert(normalize(r, m), enr)
        trusted, rest = prompt.split(f"\n<{UNTRUSTED_TAG}>\n")
        assert not any(x in trusted for x in markers), r["id"]
        assert any(x in rest for x in markers), r["id"]
        assert prompt.count("</alert>") == 1 and prompt.count(f"</{UNTRUSTED_TAG}>") == 1, r["id"]
