"""SIEM 원본 이벤트를 공통 Alert 형태로 바꾼다.

매핑 파일은 Alert 필드 이름 → 원본 필드 경로이고, 중첩 필드는 점으로 쓴다 (예: rule.id).
"""

from __future__ import annotations

from dataclasses import dataclass, fields as dc_fields
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from .models import Alert

INT_FIELDS = frozenset({"level", "status", "resp_bytes", "baseline_bytes"})
_SPECIAL = frozenset({"event_id", "source_siem", "untrusted_fields", "raw"})
MAPPABLE_FIELDS = frozenset(f.name for f in dc_fields(Alert)) - _SPECIAL


class MappingError(ValueError):
    """매핑 파일이 잘못됐거나, 이벤트에 꼭 필요한 값이 없을 때."""


@dataclass(frozen=True)
class Mapping:
    name: str
    source_siem: str
    event_id: str
    fields: dict[str, str]
    untrusted: tuple[str, ...]


def load_mapping(path: Path) -> Mapping:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise MappingError(f"매핑 파일을 읽을 수 없음: {path}: {e}") from e
    if not isinstance(data, dict):
        raise MappingError(f"매핑 파일 형식이 잘못됨: {path}")
    for key in ("name", "source_siem", "event_id", "fields"):
        if not data.get(key):
            raise MappingError(f"매핑 파일에 '{key}'가 없음: {path}")
    fields = data["fields"]
    if not isinstance(fields, dict):
        raise MappingError(f"'fields'는 '필드: 경로' 목록이어야 함: {path}")
    unknown = set(fields) - MAPPABLE_FIELDS
    if unknown:
        raise MappingError(f"알 수 없는 필드: {', '.join(sorted(unknown))}")
    if "rule_id" not in fields:
        raise MappingError(f"매핑 파일에 'fields.rule_id'가 없음: {path}")
    untrusted = tuple(data.get("untrusted") or ())
    unknown = set(untrusted) - MAPPABLE_FIELDS
    if unknown:
        raise MappingError(f"'untrusted'에 알 수 없는 필드: {', '.join(sorted(unknown))}")
    return Mapping(name=str(data["name"]), source_siem=str(data["source_siem"]),
                   event_id=str(data["event_id"]),
                   fields={str(k): str(v) for k, v in fields.items()}, untrusted=untrusted)


def _get(raw: dict, path: str) -> Any:
    cur: Any = raw
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    if cur is None or (isinstance(cur, str) and cur.strip() == ""):
        return None
    return cur


def _to_int(v: Any) -> int | None:
    if v is None or isinstance(v, bool):
        return None
    try:
        return int(str(v).strip())
    except ValueError:
        return None


def _to_datetime(v: Any) -> datetime | None:
    if isinstance(v, datetime):
        return v
    if v is None:
        return None
    s = str(v).strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        return None


def normalize(raw: dict, mapping: Mapping) -> Alert:
    event_id = _get(raw, mapping.event_id)
    if event_id is None:
        raise MappingError(f"event_id 없음 (경로 '{mapping.event_id}')")
    values: dict[str, Any] = {}
    for name, path in mapping.fields.items():
        v = _get(raw, path)
        if name in INT_FIELDS:
            values[name] = _to_int(v)
        elif name == "timestamp":
            values[name] = _to_datetime(v)
        else:
            values[name] = None if v is None else str(v)
    if values.get("rule_id") is None:
        raise MappingError(f"rule_id 없음 (이벤트 {event_id})")
    return Alert(event_id=str(event_id), source_siem=mapping.source_siem,
                 untrusted_fields=mapping.untrusted, raw=raw, **values)
