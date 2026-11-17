"""설정 파일(YAML) 읽기. 파일 안의 상대경로는 설정 파일이 있는 폴더 기준이다.

비밀값은 설정 파일에 쓰지 않는다: API 키는 llm.api_key_env에 적은 환경변수에서 읽는다.
환경변수 SIEM_WITH_LLM_URL이 있으면 llm.base_url을 덮어쓴다.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

import yaml

from .modes import PromotionConfig
from .policy import PolicyConfig

URL_ENV = "SIEM_WITH_LLM_URL"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


class ConfigError(ValueError):
    """설정 파일이 잘못됐을 때."""


@dataclass(frozen=True)
class LLMConfig:
    base_url: str
    model: str = ""
    api_key_env: str = "SIEM_WITH_LLM_API_KEY"
    timeout_s: float = 30.0
    concurrency: int = 4
    top_logprobs: int = 20

    def api_key(self, env: Mapping[str, str] | None = None) -> str | None:
        env = os.environ if env is None else env
        return env.get(self.api_key_env) or None if self.api_key_env else None


@dataclass(frozen=True)
class ServiceConfig:
    db_path: Path
    host: str = "127.0.0.1"
    port: int = 8787
    api_key_env: str = "SIEM_WITH_LLM_INGEST_KEY"
    batch_size: int = 8
    max_age_s: int = 600
    max_queue: int = 10000
    max_body_bytes: int = 1_000_000

    def ingest_key(self, env: Mapping[str, str] | None = None) -> str | None:
        env = os.environ if env is None else env
        return (env.get(self.api_key_env) or None) if self.api_key_env else None


@dataclass(frozen=True)
class Config:
    llm: LLMConfig
    question_pack: Path
    mapping: Path
    partner_cidrs_file: Path | None
    policy: PolicyConfig
    src_window_s: int = 300
    service: ServiceConfig | None = None
    sources: dict[str, Path] = field(default_factory=dict)
    outputs: tuple[dict, ...] = ()
    promotion: PromotionConfig = PromotionConfig()
    pinned_observe: frozenset[tuple[str, str]] = frozenset()


def check_bind_security(svc: ServiceConfig, env: Mapping[str, str] | None = None) -> None:
    """루프백이 아닌 주소에서 받으려면 수신 API 키가 꼭 있어야 한다."""
    if svc.host not in LOOPBACK_HOSTS and not svc.ingest_key(env):
        raise ConfigError(
            f"service.host가 {svc.host}이면 수신 API 키가 필요함: 환경변수 {svc.api_key_env}에 넣을 것")


def _section(data: dict, key: str) -> dict:
    v = data.get(key) or {}
    if not isinstance(v, dict):
        raise ConfigError(f"'{key}'는 항목 목록이어야 함")
    return v


def _build(cls: type, values: dict, section: str) -> Any:
    allowed = {f.name: f for f in fields(cls)}
    unknown = set(values) - set(allowed)
    if unknown:
        raise ConfigError(f"'{section}'에 알 수 없는 항목: {', '.join(sorted(unknown))}")
    kwargs = {}
    for k, v in values.items():
        if k == "blocked_actions":
            v = tuple(str(x) for x in (v or ()))
        kwargs[k] = v
    try:
        return cls(**kwargs)
    except TypeError as e:
        raise ConfigError(f"'{section}' 설정 오류: {e}") from e


def load_config(path: Path, env: Mapping[str, str] | None = None) -> Config:
    env = os.environ if env is None else env
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as e:
        raise ConfigError(f"설정 파일을 읽을 수 없음: {path}: {e}") from e
    if not isinstance(data, dict):
        raise ConfigError(f"설정 파일 형식이 잘못됨: {path}")
    base = path.resolve().parent

    def rel(key: str, required: bool = True) -> Path | None:
        v = data.get(key)
        if not v:
            if required:
                raise ConfigError(f"설정에 '{key}'가 없음")
            return None
        p = Path(str(v))
        return p if p.is_absolute() else base / p

    llm_values = dict(_section(data, "llm"))
    if env.get(URL_ENV):
        llm_values["base_url"] = env[URL_ENV]
    if not llm_values.get("base_url"):
        raise ConfigError("설정에 'llm.base_url'이 없음")
    llm: LLMConfig = _build(LLMConfig, llm_values, "llm")
    if not str(llm.base_url).startswith(("http://", "https://")):
        raise ConfigError(f"llm.base_url은 http:// 또는 https://로 시작해야 함: {llm.base_url}")
    if int(llm.concurrency) < 1:
        raise ConfigError("llm.concurrency는 1 이상이어야 함")

    def under_base(v: Any) -> Path:
        p = Path(str(v))
        return p if p.is_absolute() else base / p

    mapping = rel("mapping")
    enrich = _section(data, "enrich")
    return Config(
        llm=llm,
        question_pack=rel("question_pack"),  # type: ignore[arg-type]
        mapping=mapping,  # type: ignore[arg-type]
        partner_cidrs_file=rel("partner_cidrs_file", required=False),
        policy=_build(PolicyConfig, _section(data, "policy"), "policy"),
        src_window_s=int(enrich.get("src_window_s", 300)),
        service=_service(_section(data, "service"), under_base),
        sources=_sources(data, mapping, under_base),  # type: ignore[arg-type]
        outputs=_outputs(data, under_base),
        promotion=_build(PromotionConfig, _section(data, "promotion"), "promotion"),
        pinned_observe=_pinned(data),
    )


def _service(values: dict, under_base) -> ServiceConfig:
    values = dict(values)
    values["db_path"] = under_base(values.get("db_path") or "siem-with-llm.db")
    svc: ServiceConfig = _build(ServiceConfig, values, "service")
    try:
        port = int(svc.port)
        numbers = [int(svc.batch_size), int(svc.max_age_s), int(svc.max_queue), int(svc.max_body_bytes)]
    except (TypeError, ValueError) as e:
        raise ConfigError(f"'service' 숫자 항목이 잘못됨: {e}") from e
    if not 0 <= port < 65536:  # 0이면 OS가 빈 포트를 고른다
        raise ConfigError(f"service.port 범위 오류: {svc.port}")
    if min(numbers) < 1:
        raise ConfigError("service의 batch_size, max_age_s, max_queue, max_body_bytes는 1 이상이어야 함")
    return svc


def _sources(data: dict, mapping: Path, under_base) -> dict[str, Path]:
    raw = data.get("sources")
    if raw is None:
        return {"generic": mapping}
    if not isinstance(raw, dict) or not raw:
        raise ConfigError("'sources'는 '이름: 매핑 파일' 목록이어야 함")
    out = {}
    for name, path in raw.items():
        if not name or not path:
            raise ConfigError(f"'sources' 항목이 비었음: {name!r}")
        out[str(name)] = under_base(path)
    return out


def _outputs(data: dict, under_base) -> tuple[dict, ...]:
    raw = data.get("outputs")
    if raw is None:
        raw = [{"type": "jsonl", "path": "output/judgments.jsonl"}]
    if not isinstance(raw, list):
        raise ConfigError("'outputs'는 목록이어야 함")
    out = []
    for i, spec in enumerate(raw):
        if not isinstance(spec, dict) or spec.get("type") not in ("jsonl", "syslog"):
            raise ConfigError(f"outputs[{i}]: type은 jsonl 또는 syslog")
        spec = dict(spec)
        if spec["type"] == "jsonl":
            if not spec.get("path"):
                raise ConfigError(f"outputs[{i}]: jsonl에는 path 필요")
            spec["path"] = str(under_base(spec["path"]))
        elif not spec.get("host"):
            raise ConfigError(f"outputs[{i}]: syslog에는 host 필요")
        out.append(spec)
    return tuple(out)


def _pinned(data: dict) -> frozenset[tuple[str, str]]:
    raw = data.get("pinned_observe") or []
    if not isinstance(raw, list):
        raise ConfigError("'pinned_observe'는 \"source:rule_id\" 목록이어야 함")
    out = set()
    for item in raw:
        source, sep, rule_id = str(item).partition(":")
        if not sep or not source or not rule_id:
            raise ConfigError(f"pinned_observe 항목은 \"source:rule_id\" 형식: {item!r}")
        out.add((source, rule_id))
    return frozenset(out)
