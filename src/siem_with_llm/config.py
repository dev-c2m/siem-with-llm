"""설정 파일(YAML) 읽기. 파일 안의 상대경로는 설정 파일이 있는 폴더 기준이다.

비밀값은 설정 파일에 쓰지 않는다: API 키는 llm.api_key_env에 적은 환경변수에서 읽는다.
환경변수 SIEM_WITH_LLM_URL이 있으면 llm.base_url을 덮어쓴다.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

import yaml

from .policy import PolicyConfig

URL_ENV = "SIEM_WITH_LLM_URL"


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
class Config:
    llm: LLMConfig
    question_pack: Path
    mapping: Path
    partner_cidrs_file: Path | None
    policy: PolicyConfig
    src_window_s: int = 300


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

    enrich = _section(data, "enrich")
    return Config(
        llm=llm,
        question_pack=rel("question_pack"),  # type: ignore[arg-type]
        mapping=rel("mapping"),  # type: ignore[arg-type]
        partner_cidrs_file=rel("partner_cidrs_file", required=False),
        policy=_build(PolicyConfig, _section(data, "policy"), "policy"),
        src_window_s=int(enrich.get("src_window_s", 300)),
    )
