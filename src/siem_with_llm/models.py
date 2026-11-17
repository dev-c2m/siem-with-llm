"""공통 데이터 형태와 값 목록."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

LABELS = ("tp_success", "tp_failed", "fp")
VERDICTS = ("tp_success_suspect", "tp_failed", "fp", "uncertain", "blocked_partner_suspect", "unjudged")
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


@dataclass(frozen=True)
class ProbeResult:
    """Yes/No 질문 하나에 대한 LLM 답. p_yes가 None이면 판단 불가."""

    p_yes: float | None  # P(Yes) / (P(Yes) + P(No))
    coverage: float  # 상위 후보 중 Yes·No가 차지한 확률 합. 낮으면 모델이 엉뚱한 답을 하려던 것
    latency_ms: float
    error: str | None = None


@dataclass(frozen=True)
class Decision:
    verdict: str  # VERDICTS 중 하나
    confidence: float  # 0~1
    ai_action: str  # ACTIONS 중 하나
    risk_score: int  # 0~100, 정렬용


@dataclass(frozen=True)
class Enrichment:
    """원본에 없는 판단 근거. SIEM 밖에서 계산한다."""

    resp_ratio: float | None  # 응답 크기 / 평소 크기
    src_alert_count: int  # 같은 출발지에서 최근 창 안에 온 알림 수 (이번 알림 포함)
    src_is_partner: bool  # 출발지가 협력사·내부 대역인지


@dataclass(frozen=True)
class Judgment:
    """알림 하나의 판단 결과 전체."""

    alert: Alert
    enrichment: Enrichment
    probes: dict[str, ProbeResult]
    decision: Decision
    latency_ms: float  # 이 알림의 첫 질문 시작 ~ 마지막 질문 끝
    model: str
