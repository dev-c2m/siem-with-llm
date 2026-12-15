"""Renders an alert as LLM prompt text.

SIEM-produced values (rule, level, ...) go in the <alert> block. Values an attacker controls (URL,
User-Agent, ...) go only in the <untrusted_attacker_controlled> block, JSON-escaped and with `</`
neutralized, so a newline or closing tag cannot break out of the block.

The block is kept short because judging time grows with the prompt's length: missing values are left
out, and a raw log keeps only what the other fields do not already show.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence

from .models import Alert, Enrichment
from .questions import Question, QuestionPack

RENDER_VERSION = 2  # bump when render_alert's output changes; a new layout resets promotion statistics
UNTRUSTED_TAG = "untrusted_attacker_controlled"
_SEE_UNTRUSTED = "see_untrusted_block"
MAX_UNTRUSTED_CHARS = 1000
_MAX_RULE_DATA_CHARS = 80

# Combined or common access log: ip - user [time] "METHOD url proto" status size "referer" "ua"
_ACCESS_LOG = re.compile(
    r'^\S+ \S+ \S+ \[[^\]]*\] "(?P<method>\S+) (?P<url>\S+)(?: \S+)?" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?\s*$'
)


def _trusted(alert: Alert, name: str) -> str:
    if name in alert.untrusted_fields:
        return _SEE_UNTRUSTED
    # SIEM values can still embed event content, so keep them on one line and without closing tags.
    return " ".join(str(getattr(alert, name)).split()).replace("</", "<\\/")


def _untrusted(value: object) -> str:
    s = str(value)
    if len(s) > MAX_UNTRUSTED_CHARS:
        s = s[:MAX_UNTRUSTED_CHARS] + "...[truncated]"
    return json.dumps(s, ensure_ascii=False).replace("</", "<\\/")


def _access_log_rest(alert: Alert, m: re.Match) -> str:
    if alert.url and m["url"] != alert.url:
        return alert.log
    parts = [f"size={m['size']}"]
    if m["ref"] not in (None, "", "-"):
        parts.append(f"referer={m['ref']}")
    if m["ua"] not in (None, "", "-") and not alert.user_agent:
        parts.append(f"ua={m['ua']}")
    return " ".join(parts)


def _modsec_rest(log: str) -> str:
    """The rule messages of a ModSecurity audit record; the request itself is in other fields."""
    try:
        tx = json.loads(log)["transaction"]
    except (ValueError, KeyError, TypeError):
        return log
    if not isinstance(tx, dict):
        return log
    out = []
    for msg in tx.get("messages") or []:
        if not isinstance(msg, dict):
            continue
        d = msg.get("details") if isinstance(msg.get("details"), dict) else {}
        piece = str(msg.get("message", ""))
        if d.get("ruleId"):
            piece += f" [{d['ruleId']}]"
        if d.get("data"):
            piece += f" data={str(d['data'])[:_MAX_RULE_DATA_CHARS]}"
        out.append(piece)
    resp = tx.get("response") if isinstance(tx.get("response"), dict) else {}
    head = f"http_code={resp['http_code']} " if resp.get("http_code") else ""
    return head + "; ".join(out)


def _log_rest(alert: Alert) -> str:
    m = _ACCESS_LOG.match(alert.log)
    if m:
        return _access_log_rest(alert, m)
    if alert.log.lstrip().startswith("{"):
        return _modsec_rest(alert.log)
    return alert.log


def render_alert(alert: Alert, enr: Enrichment) -> str:
    skip = set(alert.untrusted_fields)
    t = lambda name: _trusted(alert, name)  # noqa: E731
    head = f"rule={t('rule_id')} level={t('level')}"
    if alert.description is not None and "description" not in skip:
        head += f" desc={t('description')}"
    src = f"src={t('src_ip')}"
    if alert.ip_reputation is not None:
        src += f" reputation={t('ip_reputation')}"
    src += f" block_exempt={'yes' if enr.src_is_block_exempt else 'no'} src_alerts={enr.src_alert_count}"
    for name in ("asset", "dst"):
        if getattr(alert, name) is not None and name not in skip:
            src += f" {name}={t(name)}"
    rows = [head, src]
    resp = []
    if alert.status is not None and "status" not in skip:
        resp.append(f"status={t('status')}")
    if alert.resp_bytes is not None and "resp_bytes" not in skip:
        resp.append(f"size={alert.resp_bytes}B")
    if enr.resp_ratio is not None:
        resp.append(f"ratio={enr.resp_ratio:.1f}x baseline")
    if resp:
        rows.append(" ".join(resp))
    # The Wazuh mapping reads device_action from the same field as status; repeating it adds nothing.
    if alert.device_action is not None and "device_action" not in skip \
            and str(alert.device_action) != str(alert.status):
        rows.append(f"device_action={t('device_action')}")

    lines = ["<alert>", *rows, "</alert>", f"<{UNTRUSTED_TAG}>"]
    for name in alert.untrusted_fields:
        value = getattr(alert, name)
        if name == "log" and value:
            value = _log_rest(alert)
        if value is None or value == "":
            continue
        lines.append(f"{name}={_untrusted(value)}")
    lines.append(f"</{UNTRUSTED_TAG}>")
    return "\n".join(lines)


def build_batched_messages(pack: QuestionPack, alert_text: str, questions: Sequence[Question]) -> list[dict]:
    """All questions about one alert in one request; the model answers with one Yes or No per question.

    The pack's system prompt is used as is: measured the same as rewording it for several questions.
    """
    lines = "\n".join(f"{i}. {q.key}: {q.text}" for i, q in enumerate(questions, 1))
    n = len(questions)
    if n == 1:
        answer = "Answer with one word, Yes or No, nothing else."
    else:
        answer = (f"Answer with {n} words separated by spaces, one Yes or No per question in the order above "
                  f"({', '.join(q.key for q in questions)}), nothing else.")
    return [
        {"role": "system", "content": pack.system_prompt},
        {"role": "user", "content": f"{alert_text}\n\nQuestions:\n{lines}\n\n{answer}"},
    ]


def build_messages(pack: QuestionPack, alert_text: str, question: Question) -> list[dict]:
    # Fixed instructions, then the alert, then the question: asking several questions about the
    # same alert reuses the cached prefix.
    return [
        {"role": "system", "content": pack.system_prompt},
        {"role": "user", "content": f"{alert_text}\n\nQuestion: {question.text}"},
    ]
