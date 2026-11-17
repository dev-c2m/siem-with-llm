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
