import pytest

from siem_with_llm.metrics import Counters, render_prometheus


def test_counters_wait_histogram_is_cumulative():
    c = Counters()
    for s in (0.5, 3, 3, 700, 5000):
        c.observe_wait(s)
    w = c.snapshot()["wait"]
    assert w["buckets"] == [1, 3, 3, 3, 3, 3, 3, 3, 4, 4] and w["count"] == 5 and w["sum"] == 5706.5


def test_render_has_queue_full_unjudged_reasons_and_wait_histogram():
    c = Counters()
    c.add("queue_full", 3)
    c.add_unjudged("stale", 2)
    c.observe_wait(10)
    text = render_prometheus(c, pending=0)
    assert "siem_with_llm_ingest_queue_full_total 3" in text
    assert 'siem_with_llm_unjudged_total{reason="stale"} 2' in text
    assert 'siem_with_llm_unjudged_total{reason="no_mapping"} 0' in text
    assert "# TYPE siem_with_llm_queue_wait_seconds histogram" in text
    assert text.count("# TYPE siem_with_llm_queue_wait_seconds") == 1
    assert 'siem_with_llm_queue_wait_seconds_bucket{le="5"} 0' in text
    assert 'siem_with_llm_queue_wait_seconds_bucket{le="15"} 1' in text
    assert 'siem_with_llm_queue_wait_seconds_bucket{le="+Inf"} 1' in text
    assert "siem_with_llm_queue_wait_seconds_count 1" in text


def test_unknown_unjudged_reason_is_refused():
    with pytest.raises(ValueError):
        Counters().add_unjudged("tired")


def test_unjudged_starts_with_every_reason_at_zero():
    assert Counters().unjudged == {"stale": 0, "no_mapping": 0, "mapping_failed": 0}
