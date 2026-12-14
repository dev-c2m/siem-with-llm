"""Shared data types and value sets."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

LABELS = ("tp_success", "tp_failed", "fp")
VERDICTS = ("tp_success_suspect", "tp_failed", "fp", "uncertain", "block_exempt_check", "unjudged")
# Shown next to the verdict in outputs; `verdict_labels` in the config replaces them (e.g. in another language).
DEFAULT_VERDICT_LABELS = {
    "tp_success_suspect": "True positive (possible success)",
    "tp_failed": "True positive (attack failed)",
    "fp": "False positive",
    "uncertain": "Needs review",
    "block_exempt_check": "Block-exempt IP (check)",
    "unjudged": "Not judged",
}
ACTIONS = ("none", "prioritize", "auto_close", "review_sample")
MODES = ("observe", "prioritize", "auto_close")
NO_YES_NO_ERROR = "no yes/no token in top_logprobs"  # ProbeResult.error when the model answered something else


@dataclass(frozen=True)
class Alert:
    """SIEM-independent alert."""

    event_id: str
    source_siem: str
    rule_id: str
    level: int | None = None
    description: str | None = None
    timestamp: datetime | None = None
    src_ip: str | None = None
    dst: str | None = None
    method: str | None = None
    url: str | None = None
    user_agent: str | None = None
    status: int | None = None
    resp_bytes: int | None = None
    baseline_bytes: int | None = None
    ip_reputation: str | None = None
    asset: str | None = None
    device_action: str | None = None
    log: str | None = None  # raw log line; only ever shown as untrusted
    untrusted_fields: tuple[str, ...] = ()
    raw: dict = field(default_factory=dict, compare=False, hash=False, repr=False)


@dataclass(frozen=True)
class ProbeResult:
    """LLM answer to one Yes/No question. p_yes is None when no answer could be read."""

    p_yes: float | None  # P(Yes) / (P(Yes) + P(No))
    coverage: float  # P(Yes) + P(No) among the top candidates; low means the model wanted another answer
    latency_ms: float
    error: str | None = None
    retryable: bool = False  # the server was unreachable or busy; the same question may work later


@dataclass(frozen=True)
class Decision:
    verdict: str
    confidence: float
    ai_action: str
    risk_score: int  # 0-100, for sorting
    policy_rule: str = ""  # short name of the policy branch that decided, for filtering
    reason: str = ""  # that branch and the values behind it, for a human


@dataclass(frozen=True)
class Enrichment:
    """Context computed outside the SIEM."""

    resp_ratio: float | None  # response size / baseline size
    src_alert_count: int  # alerts from the same source in the window, including this one
    src_is_block_exempt: bool


@dataclass(frozen=True)
class Judgment:
    alert: Alert
    enrichment: Enrichment
    probes: dict[str, ProbeResult]
    decision: Decision
    latency_ms: float  # first question start to last question end
    model: str
