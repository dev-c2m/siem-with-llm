"""Renders an alert as LLM prompt text.

SIEM-produced values (rule, level, ...) go in the <alert> block. Values an attacker controls (URL,
User-Agent, ...) go only in the <untrusted_attacker_controlled> block, JSON-escaped and with `</`
neutralized, so a newline or closing tag cannot break out of the block.
"""

from __future__ import annotations

import json

from .models import Alert, Enrichment
from .questions import Question, QuestionPack

UNKNOWN = "unknown"
UNTRUSTED_TAG = "untrusted_attacker_controlled"
_SEE_UNTRUSTED = "see_untrusted_block"
MAX_UNTRUSTED_CHARS = 1000


def _trusted(alert: Alert, name: str) -> str:
    if name in alert.untrusted_fields:
        return _SEE_UNTRUSTED
    v = getattr(alert, name)
    if v is None:
        return UNKNOWN
    # SIEM values can still embed event content, so keep them on one line and without closing tags.
    return " ".join(str(v).split()).replace("</", "<\\/")


def _untrusted(value: object) -> str:
    if value is None:
        return UNKNOWN
    s = str(value)
    if len(s) > MAX_UNTRUSTED_CHARS:
        s = s[:MAX_UNTRUSTED_CHARS] + "...[truncated]"
    return json.dumps(s, ensure_ascii=False).replace("</", "<\\/")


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
        f"block_exempt={'yes' if enr.src_is_block_exempt else 'no'} alerts_from_src_window={enr.src_alert_count}",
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
    # Fixed instructions, then the alert, then the question: asking several questions about the
    # same alert reuses the cached prefix.
    return [
        {"role": "system", "content": pack.system_prompt},
        {"role": "user", "content": f"{alert_text}\n\nQuestion: {question.text}"},
    ]
