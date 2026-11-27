"""Turns a raw SIEM event into an Alert.

A mapping file maps Alert field names to source field paths; nested fields use dots (e.g. rule.id).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, fields as dc_fields
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from .models import Alert

INT_FIELDS = frozenset({"level", "status", "resp_bytes", "baseline_bytes"})
_SPECIAL = frozenset({"event_id", "source_siem", "untrusted_fields", "raw"})
MAPPABLE_FIELDS = frozenset(f.name for f in dc_fields(Alert)) - _SPECIAL
SCOPE_SEP = "@"  # event_id = <id>@<scope>; the id comes first so a lookup by the bare id is a prefix search


class MappingError(ValueError):
    """Invalid mapping file, or an event missing a required value."""


Paths = tuple[str, ...]


@dataclass(frozen=True)
class Mapping:
    """Each field maps to one path or a list of paths; the first path with a value wins."""

    name: str
    source_siem: str
    event_id: str | Sequence[str]
    fields: dict[str, str | Sequence[str]]
    untrusted: tuple[str, ...]
    # Where the id is only unique within one sender, e.g. one Wazuh manager of a cluster.
    event_id_scope: Paths | None = None


def _paths(spec: str | Sequence[str]) -> Paths:
    return (spec,) if isinstance(spec, str) else tuple(spec)


def _load_paths(name: str, spec: object, path: Path) -> Paths:
    items = spec if isinstance(spec, list) else [spec]
    if not items or not all(isinstance(p, str) and p for p in items):
        raise MappingError(f"{name}: paths must be non-empty strings: {path}")
    return tuple(items)


def load_mapping(path: Path) -> Mapping:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise MappingError(f"cannot read mapping file {path}: {e}") from e
    if not isinstance(data, dict):
        raise MappingError(f"invalid mapping file: {path}")
    for key in ("name", "source_siem", "event_id", "fields"):
        if not data.get(key):
            raise MappingError(f"mapping file has no '{key}': {path}")
    fields = data["fields"]
    if not isinstance(fields, dict):
        raise MappingError(f"'fields' must map field names to paths: {path}")
    unknown = set(fields) - MAPPABLE_FIELDS
    if unknown:
        raise MappingError(f"unknown fields: {', '.join(sorted(unknown))}")
    if "rule_id" not in fields:
        raise MappingError(f"mapping file has no 'fields.rule_id': {path}")
    untrusted = tuple(data.get("untrusted") or ())
    unknown = set(untrusted) - MAPPABLE_FIELDS
    if unknown:
        raise MappingError(f"unknown fields in 'untrusted': {', '.join(sorted(unknown))}")
    scope = data.get("event_id_scope")
    return Mapping(name=str(data["name"]), source_siem=str(data["source_siem"]),
                   event_id=_load_paths("event_id", data["event_id"], path),
                   fields={str(k): _load_paths(f"fields.{k}", v, path) for k, v in fields.items()},
                   untrusted=untrusted,
                   event_id_scope=None if scope is None else _load_paths("event_id_scope", scope, path))


def _get(raw: dict, path: str) -> Any:
    cur: Any = raw
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    if cur is None or (isinstance(cur, str) and cur.strip() == ""):
        return None
    return cur


def _first(raw: dict, spec: str | Sequence[str]) -> Any:
    for p in _paths(spec):
        v = _get(raw, p)
        if v is not None:
            return v
    return None


def _to_int(v: Any) -> int | None:
    if v is None or isinstance(v, bool):
        return None
    s = str(v).strip()
    try:
        return int(s)
    except ValueError:
        pass
    try:
        f = float(s)  # some SIEMs export integers as 1234.0
    except ValueError:
        return None
    return int(f) if f.is_integer() else None


_BASIC_OFFSET = re.compile(r"([+-])(\d{2})(\d{2})$")


def _to_datetime(v: Any) -> datetime | None:
    if isinstance(v, datetime):
        return v
    if v is None:
        return None
    s = str(v).strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    s = _BASIC_OFFSET.sub(r"\1\2:\3", s)  # Python 3.10 cannot parse "+0000" (Wazuh writes it)
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        return None


def normalize(raw: dict, mapping: Mapping) -> Alert:
    event_id = _first(raw, mapping.event_id)
    if event_id is None:
        raise MappingError(f"no event_id (path '{', '.join(_paths(mapping.event_id))}')")
    if mapping.event_id_scope:
        scope = _first(raw, mapping.event_id_scope)
        if scope is not None and str(scope):
            event_id = f"{event_id}{SCOPE_SEP}{scope}"
    values: dict[str, Any] = {}
    for name, path in mapping.fields.items():
        v = _first(raw, path)
        if name in INT_FIELDS:
            values[name] = _to_int(v)
        elif name == "timestamp":
            values[name] = _to_datetime(v)
        else:
            values[name] = None if v is None else str(v)
    if values.get("rule_id") is None:
        raise MappingError(f"no rule_id (event {event_id})")
    return Alert(event_id=str(event_id), source_siem=mapping.source_siem,
                 untrusted_fields=mapping.untrusted, raw=raw, **values)
