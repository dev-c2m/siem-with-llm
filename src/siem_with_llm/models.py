"""공통 데이터 형태와 값 목록."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

LABELS = ("tp_success", "tp_failed", "fp")
VERDICTS = ("tp_success_suspect", "tp_failed", "fp", "uncertain", "blocked_partner_suspect")
ACTIONS = ("none", "prioritize", "auto_close", "review_sample")
MODES = ("observe", "prioritize", "auto_close")


@dataclass(frozen=True)
class Alert:
    """SIEM 종류와 상관없는 공통 알림 형태."""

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
    untrusted_fields: tuple[str, ...] = ()
    raw: dict = field(default_factory=dict, compare=False, hash=False, repr=False)
