"""Loads the YAML config. Relative paths in the file are relative to the file's folder.

Secrets never go in the config file: API keys are read from the environment variables it names.
SIEM_WITH_LLM_URL, if set, overrides llm.base_url.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

import yaml

from .models import DEFAULT_VERDICT_LABELS
from .modes import PromotionConfig
from .policy import PolicyConfig

URL_ENV = "SIEM_WITH_LLM_URL"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_TOP_KEYS = frozenset({"llm", "question_pack", "block_exempt_cidrs_file", "enrich", "policy", "service",
                       "sources", "outputs", "promotion", "pinned_observe", "verdict_labels"})
# wazuh_indexer keys are checked by _check_indexer, which also catches a password put in the file.
_OUTPUT_KEYS = {"jsonl": frozenset({"type", "path"}), "syslog": frozenset({"type", "host", "port", "protocol"})}


class ConfigError(ValueError):
    """Invalid config file."""


@dataclass(frozen=True)
class LLMConfig:
    base_url: str
    model: str = ""
    api_key_env: str = "SIEM_WITH_LLM_API_KEY"
    timeout_s: float = 30.0
    concurrency: int | str = "auto"  # "auto": ask the LLM server for its slot count
    top_logprobs: int = 20
    batch_questions: bool = True  # all questions of an alert in one request (about 2x faster); False: one each

    def api_key(self, env: Mapping[str, str] | None = None) -> str | None:
        env = os.environ if env is None else env
        return (env.get(self.api_key_env) or None) if self.api_key_env else None


@dataclass(frozen=True)
class ServiceConfig:
    db_path: Path
    host: str = "127.0.0.1"
    port: int = 8787
    api_key_env: str = "SIEM_WITH_LLM_INGEST_KEY"
    max_age_s: int = 600
    max_queue: int = 10000
    max_body_bytes: int = 1_000_000
    retention_days: int = 0  # 0 keeps everything

    def ingest_key(self, env: Mapping[str, str] | None = None) -> str | None:
        env = os.environ if env is None else env
        return (env.get(self.api_key_env) or None) if self.api_key_env else None


@dataclass(frozen=True)
class Config:
    llm: LLMConfig
    question_pack: Path
    block_exempt_cidrs_file: Path | None
    policy: PolicyConfig
    src_window_s: int = 300
    service: ServiceConfig | None = None  # always set by load_config
    sources: dict[str, Path] = field(default_factory=dict)  # source name -> mapping file
    outputs: tuple[dict, ...] = ()
    promotion: PromotionConfig = PromotionConfig()
    pinned_observe: frozenset[tuple[str, str]] = frozenset()
    verdict_labels: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_VERDICT_LABELS))


def check_bind_security(svc: ServiceConfig, env: Mapping[str, str] | None = None) -> None:
    """Listening on anything but loopback requires an ingest API key."""
    if svc.host not in LOOPBACK_HOSTS and not svc.ingest_key(env):
        raise ConfigError(
            f"service.host {svc.host} is not loopback, so an ingest API key is required: "
            f"set the {svc.api_key_env} environment variable")


def _section(data: dict, key: str) -> dict:
    v = data.get(key) or {}
    if not isinstance(v, dict):
        raise ConfigError(f"'{key}' must be a mapping")
    return v


def _whole(value: Any, name: str, minimum: int, maximum: int | None = None) -> int:
    # bool is an int in Python (true would pass as 1), and int("8787") would pass while the string is kept.
    ok = isinstance(value, int) and not isinstance(value, bool) and value >= minimum
    if not ok or (maximum is not None and value > maximum):
        limit = f"from {minimum} to {maximum}" if maximum is not None else f"of at least {minimum}"
        raise ConfigError(f"{name} must be a whole number {limit}, got {value!r}")
    return value


def _build(cls: type, values: dict, section: str) -> Any:
    allowed = {f.name: f for f in fields(cls)}
    unknown = set(values) - set(allowed)
    if unknown:
        raise ConfigError(f"unknown keys in '{section}': {', '.join(sorted(unknown))}")
    kwargs = {}
    for k, v in values.items():
        if k == "blocked_actions" and isinstance(v, list):
            v = tuple(str(x) for x in v)  # YAML reads 403 as a number
        elif k == "blocked_actions" and v is None:
            v = ()
        kwargs[k] = v
    try:
        return cls(**kwargs)
    except (TypeError, ValueError) as e:
        raise ConfigError(f"invalid '{section}': {e}") from e


def load_config(path: Path, env: Mapping[str, str] | None = None) -> Config:
    env = os.environ if env is None else env
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as e:
        raise ConfigError(f"cannot read config file {path}: {e}") from e
    if not isinstance(data, dict):
        raise ConfigError(f"invalid config file: {path}")
    if "mapping" in data:
        raise ConfigError("'mapping' was replaced by 'sources': remove 'mapping' and list each mapping file "
                          "under sources, e.g. sources: {generic: <mapping file>}")
    # A misspelled section would otherwise be ignored and its defaults used without a word.
    unknown = sorted(set(map(str, data)) - _TOP_KEYS)
    if unknown:
        raise ConfigError(f"unknown keys in the config file: {', '.join(unknown)} "
                          f"(expected: {', '.join(sorted(_TOP_KEYS))})")
    base = path.resolve().parent

    def under_base(v: Any) -> Path:
        p = Path(str(v))
        return p if p.is_absolute() else base / p

    def rel(key: str, required: bool = True) -> Path | None:
        v = data.get(key)
        if not v:
            if required:
                raise ConfigError(f"config has no '{key}'")
            return None
        return under_base(v)

    llm_values = dict(_section(data, "llm"))
    if env.get(URL_ENV):
        llm_values["base_url"] = env[URL_ENV]
    if not llm_values.get("base_url"):
        raise ConfigError("config has no 'llm.base_url'")
    llm: LLMConfig = _build(LLMConfig, llm_values, "llm")
    if not str(llm.base_url).startswith(("http://", "https://")):
        raise ConfigError(f"llm.base_url must start with http:// or https://: {llm.base_url}")
    c = llm.concurrency
    if c != "auto" and (isinstance(c, bool) or not isinstance(c, int) or c < 1):
        raise ConfigError(f"llm.concurrency must be auto or a whole number of at least 1, got {c!r}")
    t = llm.timeout_s
    if isinstance(t, bool) or not isinstance(t, (int, float)) or not 0 < t < float("inf"):
        raise ConfigError(f"llm.timeout_s must be a number of seconds above 0, got {t!r}")
    _whole(llm.top_logprobs, "llm.top_logprobs", 2)  # Yes and No must both fit
    if not isinstance(llm.batch_questions, bool):
        raise ConfigError(f"llm.batch_questions must be true or false, got {llm.batch_questions!r}")

    enrich = _section(data, "enrich")
    unknown = sorted(map(str, set(enrich) - {"src_window_s"}))
    if unknown:
        raise ConfigError(f"unknown keys in 'enrich': {', '.join(unknown)}")
    sources = _sources(data, under_base)
    outputs = _outputs(data, under_base)
    for i, spec in enumerate(outputs):
        unknown = sorted(set(spec.get("sources") or ()) - set(sources))
        if unknown:
            raise ConfigError(f"outputs[{i}]: unknown sources: {', '.join(unknown)}")
    return Config(
        llm=llm,
        question_pack=rel("question_pack"),  # type: ignore[arg-type]
        block_exempt_cidrs_file=rel("block_exempt_cidrs_file", required=False),
        policy=_build(PolicyConfig, _section(data, "policy"), "policy"),
        src_window_s=_whole(enrich.get("src_window_s", 300), "enrich.src_window_s", 0),
        service=_service(_section(data, "service"), under_base),
        sources=sources,  # type: ignore[arg-type]
        outputs=outputs,
        promotion=_build(PromotionConfig, _section(data, "promotion"), "promotion"),
        pinned_observe=_pinned(data, sources),
        verdict_labels=_verdict_labels(data),
    )


def _service(values: dict, under_base) -> ServiceConfig:
    values = dict(values)
    if "batch_size" in values:
        raise ConfigError("service.batch_size was removed: the batch now follows llm.concurrency; delete it")
    values["db_path"] = under_base(values.get("db_path") or "siem-with-llm.db")
    svc: ServiceConfig = _build(ServiceConfig, values, "service")
    _whole(svc.port, "service.port", 0, 65535)  # 0 lets the OS pick a free port
    for name in ("max_age_s", "max_queue", "max_body_bytes"):
        _whole(getattr(svc, name), f"service.{name}", 1)
    _whole(svc.retention_days, "service.retention_days (days; 0 keeps everything)", 0)
    if not isinstance(svc.host, str) or not svc.host:
        raise ConfigError(f"service.host must be an address, got {svc.host!r}")
    return svc


def _sources(data: dict, under_base) -> dict[str, Path]:
    raw = data.get("sources")
    if not isinstance(raw, dict) or not raw:
        raise ConfigError("'sources' must map source names to mapping files")
    out = {}
    for name, path in raw.items():
        if not name or not path:
            raise ConfigError(f"empty entry in 'sources': {name!r}")
        out[str(name)] = under_base(path)
    return out


def _outputs(data: dict, under_base) -> tuple[dict, ...]:
    raw = data.get("outputs")
    if raw is None:
        raw = [{"type": "jsonl", "path": "output/judgments.jsonl"}]
    if not isinstance(raw, list):
        raise ConfigError("'outputs' must be a list")
    from .outputs import indexer_sink_name

    out = []
    indexers: dict[str, int] = {}
    for i, spec in enumerate(raw):
        if not isinstance(spec, dict) or spec.get("type") not in ("jsonl", "syslog", "wazuh_indexer"):
            raise ConfigError(f"outputs[{i}]: type must be jsonl, syslog or wazuh_indexer")
        spec = dict(spec)
        allowed = _OUTPUT_KEYS.get(spec["type"])
        if allowed is not None and set(spec) - allowed:
            raise ConfigError(f"outputs[{i}]: unknown keys for {spec['type']}: "
                              f"{', '.join(sorted(map(str, set(spec) - allowed)))}")
        if spec["type"] == "jsonl":
            if not spec.get("path"):
                raise ConfigError(f"outputs[{i}]: jsonl needs a path")
            spec["path"] = str(under_base(spec["path"]))
        elif spec["type"] == "syslog":
            if not spec.get("host"):
                raise ConfigError(f"outputs[{i}]: syslog needs a host")
        else:
            _check_indexer(i, spec, under_base)
            try:
                name = indexer_sink_name(spec["url"])
            except ValueError as exc:
                raise ConfigError(f"outputs[{i}]: wazuh_indexer url: {exc}") from None
            # Their database queues are kept under this name, so each would also write the other's.
            if name in indexers:
                raise ConfigError(f"outputs[{i}]: outputs[{indexers[name]}] already writes to the indexer at "
                                  f"{spec['url']}; list it once (sources picks what it gets)")
            indexers[name] = i
        out.append(spec)
    return tuple(out)


_INDEXER_KEYS = frozenset({"type", "url", "username", "password_env", "ca_cert", "verify_hostname",
                           "index_pattern", "write_to_alert", "judgment_index", "max_wait_s", "sources"})


def _check_indexer(i: int, spec: dict, under_base) -> None:
    if "password" in spec:
        raise ConfigError(f"outputs[{i}]: do not put the password in the config file; "
                          "name an environment variable with password_env")
    unknown = set(spec) - _INDEXER_KEYS
    if unknown:
        raise ConfigError(f"outputs[{i}]: unknown keys for wazuh_indexer: {', '.join(sorted(unknown))}")
    if not str(spec.get("url") or "").startswith(("http://", "https://")):
        raise ConfigError(f"outputs[{i}]: wazuh_indexer url must start with http:// or https://")
    if not spec.get("username"):
        raise ConfigError(f"outputs[{i}]: wazuh_indexer needs a username")
    if spec.get("ca_cert"):
        spec["ca_cert"] = str(under_base(spec["ca_cert"]))
    if "sources" in spec:
        names = spec["sources"]
        if not isinstance(names, list) or not all(isinstance(n, str) and n for n in names):
            raise ConfigError(f"outputs[{i}]: wazuh_indexer sources must be a list of source names")


def _verdict_labels(data: dict) -> dict[str, str]:
    raw = data.get("verdict_labels") or {}
    if not isinstance(raw, dict):
        raise ConfigError("'verdict_labels' must map verdicts to display names")
    unknown = sorted(set(map(str, raw)) - set(DEFAULT_VERDICT_LABELS))
    if unknown:
        raise ConfigError(f"verdict_labels: unknown verdicts: {', '.join(unknown)} "
                          f"(expected: {', '.join(DEFAULT_VERDICT_LABELS)})")
    for verdict, label in raw.items():
        if not isinstance(label, str) or not label.strip():
            raise ConfigError(f"verdict_labels: the label for {verdict} must be a non-empty string")
    return {**DEFAULT_VERDICT_LABELS, **{str(k): v for k, v in raw.items()}}


def _pinned(data: dict, sources: Mapping[str, Path]) -> frozenset[tuple[str, str]]:
    raw = data.get("pinned_observe") or []
    if not isinstance(raw, list):
        raise ConfigError("'pinned_observe' must be a list of \"source:rule_id\"")
    out = set()
    for item in raw:
        source, sep, rule_id = str(item).partition(":")
        if not sep or not source or not rule_id:
            raise ConfigError(f"pinned_observe entries must be \"source:rule_id\": {item!r}")
        if source not in sources:
            raise ConfigError(f"pinned_observe {item!r}: unknown source {source!r} "
                              f"(sources: {', '.join(sorted(sources))})")
        out.add((source, rule_id))
    return frozenset(out)
