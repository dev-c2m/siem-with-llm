"""알림을 LLM 프롬프트 텍스트로 바꾼다.

SIEM이 만든 값(룰, 레벨 등)은 <alert> 블록에, 공격자가 마음대로 넣을 수 있는 값(URL, User-Agent 등)은
<untrusted_attacker_controlled> 블록에만 넣는다. 공격자 값은 JSON 문자열로 이스케이프하고 `</`를 막아
줄바꿈이나 닫는 태그로 블록을 빠져나가지 못하게 한다.
"""

from __future__ import annotations

import json

from .models import Alert, Enrichment
from .questions import Question, QuestionPack

UNKNOWN = "unknown"
UNTRUSTED_TAG = "untrusted_attacker_controlled"
_SEE_UNTRUSTED = "see_untrusted_block"


def _trusted(alert: Alert, name: str) -> str:
    if name in alert.untrusted_fields:
        return _SEE_UNTRUSTED
    v = getattr(alert, name)
    if v is None:
        return UNKNOWN
    # SIEM 값이라도 이벤트 내용이 섞일 수 있으니 줄바꿈과 닫는 태그를 막는다 (프롬프트 구조 보호)
    return " ".join(str(v).split()).replace("</", "<\\/")


def _untrusted(value: object) -> str:
    if value is None:
        return UNKNOWN
    return json.dumps(str(value), ensure_ascii=False).replace("</", "<\\/")


def render_alert(alert: Alert, enr: Enrichment) -> str:
    t = lambda name: _trusted(alert, name)  # noqa: E731
    size = UNKNOWN if alert.resp_bytes is None else f"{alert.resp_bytes}B"
    if "resp_bytes" in alert.untrusted_fields:
        size = _SEE_UNTRUSTED
    ratio = UNKNOWN if enr.resp_ratio is None else f"{enr.resp_ratio:.1f}x baseline"
    lines = [
        "<alert>",
        f"rule={t('rule_id')} level={t('level')} desc={t('description')}",
        f"src_ip={t('src_ip')} reputation={t('ip_reputation')} "
        f"partner={'yes' if enr.src_is_partner else 'no'} alerts_from_src_window={enr.src_alert_count}",
        f"asset={t('asset')} dst={t('dst')}",
        f"response status={t('status')} size={size} ratio={ratio}",
        f"device_action={t('device_action')}",
        "</alert>",
        f"<{UNTRUSTED_TAG}>",
    ]
    for name in alert.untrusted_fields:
        lines.append(f"{name}={_untrusted(getattr(alert, name))}")
    lines.append(f"</{UNTRUSTED_TAG}>")
    return "\n".join(lines)


def build_messages(pack: QuestionPack, alert_text: str, question: Question) -> list[dict]:
    # 순서: [고정 지시문][알림][질문] → 같은 알림에 질문을 여러 번 해도 앞부분을 캐시로 재사용할 수 있다
    return [
        {"role": "system", "content": pack.system_prompt},
        {"role": "user", "content": f"{alert_text}\n\nQuestion: {question.text}"},
    ]
