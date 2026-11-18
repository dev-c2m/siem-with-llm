from datetime import datetime, timedelta, timezone

import pytest

from siem_with_llm.enrich import Enricher, load_block_exempt_cidrs
from siem_with_llm.models import Alert

T0 = datetime(2026, 11, 18, 0, 0, tzinfo=timezone.utc)


def alert(eid, src, ts, resp=None, base=None):
    return Alert(event_id=eid, source_siem="generic", rule_id="1", timestamp=ts, src_ip=src,
                 resp_bytes=resp, baseline_bytes=base)


def test_block_exempt_cidrs(tmp_path):
    p = tmp_path / "p.txt"
    p.write_text("# exempt\n198.51.100.0/28\n\n192.0.2.5\n", encoding="utf-8")
    nets = load_block_exempt_cidrs(p)
    e = Enricher(nets)
    assert e.enrich(alert("a", "198.51.100.3", T0)).src_is_block_exempt
    assert e.enrich(alert("b", "192.0.2.5", T0)).src_is_block_exempt
    assert not e.enrich(alert("c", "203.0.113.1", T0)).src_is_block_exempt
    assert not e.enrich(alert("d", "not-an-ip", T0)).src_is_block_exempt
    assert load_block_exempt_cidrs(None) == []


def test_invalid_cidr_line_reports_line_number(tmp_path):
    p = tmp_path / "p.txt"
    p.write_text("198.51.100.0/28\nnot-an-ip\n", encoding="utf-8")
    with pytest.raises(ValueError, match="line 2"):
        load_block_exempt_cidrs(p)


def test_src_alert_count_window():
    e = Enricher([], window_s=300)
    assert e.enrich(alert("1", "203.0.113.9", T0)).src_alert_count == 1
    assert e.enrich(alert("2", "203.0.113.9", T0 + timedelta(seconds=100))).src_alert_count == 2
    # T0 is 400s old and drops out; T0+100 is exactly 300s old and stays.
    assert e.enrich(alert("3", "203.0.113.9", T0 + timedelta(seconds=400))).src_alert_count == 2
    assert e.enrich(alert("4", "192.0.2.9", T0)).src_alert_count == 1
    assert e.enrich(alert("5", None, T0)).src_alert_count == 0


def test_src_alert_count_out_of_order():
    e = Enricher([], window_s=300)
    e.enrich(alert("1", "203.0.113.9", T0 + timedelta(seconds=500)))
    e.enrich(alert("2", "203.0.113.9", T0))
    assert e.enrich(alert("3", "203.0.113.9", T0 + timedelta(seconds=600))).src_alert_count == 2
    assert e.enrich(alert("4", "203.0.113.9", T0 + timedelta(seconds=100))).src_alert_count == 2


def test_old_sources_are_forgotten():
    e = Enricher([], window_s=300)
    for i in range(2000):
        e.enrich(alert(f"a{i}", f"2001:db8:1::{i:x}", T0))
    later = T0 + timedelta(seconds=10_000)
    for i in range(1000):
        e.enrich(alert(f"b{i}", f"2001:db8:2::{i:x}", later))
    assert e.tracked_sources <= 1000


def test_resp_ratio():
    e = Enricher([])
    assert e.enrich(alert("1", None, T0, resp=1000, base=250)).resp_ratio == 4.0
    assert e.enrich(alert("2", None, T0, resp=1000, base=0)).resp_ratio is None
    assert e.enrich(alert("3", None, T0, resp=1000)).resp_ratio is None
