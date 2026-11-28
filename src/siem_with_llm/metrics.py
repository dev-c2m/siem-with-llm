"""Service counters and their Prometheus text format."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field

QUEUE_WAIT_BUCKETS: tuple[float, ...] = (1, 5, 15, 30, 60, 120, 300, 600, 1800, 3600)  # seconds
UNJUDGED_REASONS = ("stale", "no_mapping", "mapping_failed")
_NAMED = ("accepted", "duplicates", "ingest_rejected", "queue_full", "output_errors", "llm_errors")


@dataclass
class Counters:
    accepted: int = 0
    duplicates: int = 0
    ingest_rejected: int = 0  # events that were not valid
    queue_full: int = 0  # events refused because the queue was full
    judged: dict[str, int] = field(default_factory=dict)  # per verdict
    unjudged: dict[str, int] = field(default_factory=lambda: dict.fromkeys(UNJUDGED_REASONS, 0))
    output_errors: int = 0
    llm_errors: int = 0  # alerts put back in the queue because the LLM server did not answer
    latency_sum_ms: float = 0.0
    latency_count: int = 0
    # received -> judgment saved, judged alerts only; one count per bucket bound (cumulative)
    wait_buckets: list[int] = field(default_factory=lambda: [0] * len(QUEUE_WAIT_BUCKETS))
    wait_sum_s: float = 0.0
    wait_count: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def add(self, name: str, n: int = 1) -> None:
        if name not in _NAMED:
            raise ValueError(f"unknown counter: {name}")
        with self._lock:
            setattr(self, name, getattr(self, name) + n)

    def add_unjudged(self, reason: str, n: int = 1) -> None:
        if reason not in UNJUDGED_REASONS:
            raise ValueError(f"unknown unjudged reason: {reason}")
        with self._lock:
            self.unjudged[reason] += n

    def observe_wait(self, seconds: float) -> None:
        with self._lock:
            for i, bound in enumerate(QUEUE_WAIT_BUCKETS):
                if seconds <= bound:
                    self.wait_buckets[i] += 1
            self.wait_sum_s += seconds
            self.wait_count += 1

    def add_judged(self, verdict: str, latency_ms: float) -> None:
        with self._lock:
            self.judged[verdict] = self.judged.get(verdict, 0) + 1
            self.latency_sum_ms += latency_ms
            self.latency_count += 1

    def snapshot(self) -> dict:
        with self._lock:
            return {"accepted": self.accepted, "duplicates": self.duplicates,
                    "ingest_rejected": self.ingest_rejected, "queue_full": self.queue_full,
                    "judged": dict(self.judged), "unjudged": dict(self.unjudged),
                    "output_errors": self.output_errors, "llm_errors": self.llm_errors,
                    "latency_sum_ms": self.latency_sum_ms, "latency_count": self.latency_count,
                    "wait": {"buckets": list(self.wait_buckets), "sum": self.wait_sum_s, "count": self.wait_count}}


def render_prometheus(c: Counters, pending: int, gauges: dict[str, float] | None = None,
                      counters: dict[str, float] | None = None) -> str:
    s = c.snapshot()
    lines: list[str] = []

    def metric(name: str, kind: str, value, labels: dict[str, str] | None = None, header: bool = True):
        if header:
            lines.append(f"# TYPE {name} {kind}")
        lab = "{" + ",".join(f'{k}="{v}"' for k, v in labels.items()) + "}" if labels else ""
        lines.append(f"{name}{lab} {value}")

    metric("siem_with_llm_queue_pending", "gauge", pending)
    metric("siem_with_llm_ingest_accepted_total", "counter", s["accepted"])
    metric("siem_with_llm_ingest_duplicates_total", "counter", s["duplicates"])
    metric("siem_with_llm_ingest_rejected_total", "counter", s["ingest_rejected"])
    metric("siem_with_llm_ingest_queue_full_total", "counter", s["queue_full"])
    lines.append("# TYPE siem_with_llm_judged_total counter")
    for verdict in sorted(s["judged"]):
        metric("siem_with_llm_judged_total", "counter", s["judged"][verdict], {"verdict": verdict}, header=False)
    lines.append("# TYPE siem_with_llm_unjudged_total counter")
    for reason in UNJUDGED_REASONS:
        metric("siem_with_llm_unjudged_total", "counter", s["unjudged"][reason], {"reason": reason}, header=False)
    metric("siem_with_llm_output_errors_total", "counter", s["output_errors"])
    metric("siem_with_llm_llm_errors_total", "counter", s["llm_errors"])
    metric("siem_with_llm_judge_latency_ms_sum", "counter", round(s["latency_sum_ms"], 3))
    metric("siem_with_llm_judge_latency_ms_count", "counter", s["latency_count"])
    wait = s["wait"]
    lines.append("# TYPE siem_with_llm_queue_wait_seconds histogram")
    for bound, n in zip(QUEUE_WAIT_BUCKETS, wait["buckets"]):
        metric("siem_with_llm_queue_wait_seconds_bucket", "histogram", n, {"le": f"{bound:g}"}, header=False)
    metric("siem_with_llm_queue_wait_seconds_bucket", "histogram", wait["count"], {"le": "+Inf"}, header=False)
    metric("siem_with_llm_queue_wait_seconds_sum", "histogram", round(wait["sum"], 3), header=False)
    metric("siem_with_llm_queue_wait_seconds_count", "histogram", wait["count"], header=False)
    for name in sorted(gauges or {}):
        metric(name, "gauge", gauges[name])
    for name in sorted(counters or {}):
        metric(name, "counter", counters[name])
    return "\n".join(lines) + "\n"
