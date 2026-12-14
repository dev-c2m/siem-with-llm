"""`siem-with-llm check`: finds setup problems before `serve` runs into them.

Reads the config and the files it names, asks the LLM server one tiny question, and tests the
Wazuh indexer login and permissions. It changes nothing: the database is not opened (that could
migrate it), outputs are not created, and the indexer write test cannot write (see
WazuhIndexerSink.check_access). Secret values never appear in the results, only the names of the
environment variables that hold them.
"""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit

from .config import Config, ConfigError, check_bind_security, load_config
from .enrich import load_block_exempt_cidrs
from .mapping import MappingError, load_mapping
from .models import NO_YES_NO_ERROR
from .outputs import INDEXER_PASSWORD_ENV, ai_field_paths, indexer_sink, syslog_addresses
from .questions import PackError, load_pack
from .service import DEFAULT_CONCURRENCY, build_backend

OK, WARN, FAIL, SKIP = "OK", "WARN", "FAIL", "SKIP"

# Small on purpose: one output token, and a question every model answers Yes to.
PROBE_MESSAGES = [{"role": "system", "content": "Answer with Yes or No."},
                  {"role": "user", "content": "Is 2 + 2 equal to 4?"}]


@dataclass(frozen=True)
class CheckResult:
    status: str  # OK, WARN (works but may not do what was meant), FAIL or SKIP (could not be tested)
    name: str
    detail: str


def display_url(url: str) -> str:
    """The URL without user info, query or fragment, which may hold credentials."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return "<invalid url>"
    if ":" in host:
        host = f"[{host}]"
    return urlunsplit((parts.scheme, host + (f":{port}" if port else ""), parts.path, "", ""))


def _host_port(url: str) -> str:
    try:
        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        return f"{parts.hostname}:{port}"
    except ValueError:
        return "<invalid url>"


def _secrets(cfg: Config, env: Mapping[str, str]) -> list[str]:
    values = [cfg.llm.api_key(env), cfg.service.ingest_key(env) if cfg.service else None]
    for spec in cfg.outputs:
        if spec.get("type") == "wazuh_indexer":
            values.append(env.get(spec.get("password_env") or INDEXER_PASSWORD_ENV))
    for url in [cfg.llm.base_url, *(s.get("url") for s in cfg.outputs)]:
        try:
            parts = urlsplit(str(url or ""))
            values += [parts.password, unquote(parts.password or "") or None]
        except ValueError:
            pass
    # Shorter values would also match ordinary words; they are only ever echoed by an unexpected error.
    return sorted({v for v in values if v and len(v) >= 4}, key=len, reverse=True)


def run_checks(config_path: Path, env: Mapping[str, str] | None = None) -> Iterator[CheckResult]:
    env = os.environ if env is None else env
    try:
        cfg = load_config(Path(config_path), env)
    except ConfigError as e:
        yield CheckResult(FAIL, "config", str(e))
        return
    secrets = _secrets(cfg, env)
    for r in _all(cfg, config_path, env):
        detail = r.detail
        for s in secrets:  # in case a server or library error echoes one back
            detail = detail.replace(s, "***")
        yield replace(r, detail=detail)


def _all(cfg: Config, config_path: Path, env: Mapping[str, str]) -> Iterator[CheckResult]:
    yield CheckResult(OK, "config", str(config_path))
    yield from _files(cfg)
    yield _ingest(cfg, env)
    yield from _llm(cfg, env)
    fields = None
    if any(spec.get("type") == "wazuh_indexer" for spec in cfg.outputs):
        try:
            fields = ai_field_paths(q.key for q in load_pack(cfg.question_pack).questions)
        except PackError:
            fields = None
    for spec in cfg.outputs:
        if spec.get("type") == "wazuh_indexer":
            yield from _indexer(spec, env, fields)
        elif spec.get("type") == "syslog":
            yield _syslog(spec)


def _files(cfg: Config) -> Iterator[CheckResult]:
    try:
        pack = load_pack(cfg.question_pack)
        yield CheckResult(OK, "question pack", f"{pack.name} v{pack.version}, {len(pack.questions)} questions "
                                               f"({cfg.question_pack.name})")
    except PackError as e:
        yield CheckResult(FAIL, "question pack", str(e))
    for name, path in sorted(cfg.sources.items()):
        try:
            m = load_mapping(path)
            yield CheckResult(OK, f"mapping {name}", f"{path.name} ({m.source_siem} alerts)")
        except MappingError as e:
            yield CheckResult(FAIL, f"mapping {name}", str(e))
    if cfg.block_exempt_cidrs_file is not None:
        try:
            nets = load_block_exempt_cidrs(cfg.block_exempt_cidrs_file)
            ranges = f"{len(nets)} range" + ("" if len(nets) == 1 else "s")
            yield CheckResult(OK, "block-exempt list", f"{ranges} ({cfg.block_exempt_cidrs_file.name})")
        except (OSError, ValueError) as e:
            yield CheckResult(FAIL, "block-exempt list", str(e))


def _ingest(cfg: Config, env: Mapping[str, str]) -> CheckResult:
    svc = cfg.service
    try:
        check_bind_security(svc, env)
    except ConfigError as e:
        return CheckResult(FAIL, "ingest", str(e))
    where = f"{svc.host}:{svc.port}"
    if svc.ingest_key(env):
        return CheckResult(OK, "ingest", f"{where}, key set in {svc.api_key_env}")
    return CheckResult(OK, "ingest", f"{where}, loopback without a key: only this machine can send alerts")


def _llm(cfg: Config, env: Mapping[str, str]) -> Iterator[CheckResult]:
    url = display_url(cfg.llm.base_url)
    backend = build_backend(cfg, env)
    try:
        r = backend.probe(PROBE_MESSAGES)
    except Exception as e:  # noqa: BLE001 - e.g. a URL the HTTP library rejects
        yield CheckResult(FAIL, "llm server", f"{url}: {type(e).__name__}")
        yield CheckResult(SKIP, "llm logprobs", "the LLM server did not answer")
        return
    if r.error and r.error.startswith(("connection error", "HTTP ")):
        hint = ""
        if r.error.startswith(("HTTP 401", "HTTP 403")) and not cfg.llm.api_key(env) and cfg.llm.api_key_env:
            hint = f" ({cfg.llm.api_key_env} is not set)"
        yield CheckResult(FAIL, "llm server", f"{url}: {r.error}{hint}")
        yield CheckResult(SKIP, "llm logprobs", "the LLM server did not answer")
        return

    detail = f"{url}, model {backend.discover_model_name()}, answered in {r.latency_ms:.0f} ms"
    if cfg.llm.concurrency == "auto":
        slots = backend.discover_slots()
        detail += (f", {slots} slots" if slots else
                   f", the server did not report its slots, using {DEFAULT_CONCURRENCY} (set llm.concurrency)")
    yield CheckResult(OK, "llm server", detail)

    top = f"the top {cfg.llm.top_logprobs} candidates"
    if r.error is None:
        share = f"Yes/No are {r.coverage:.0%} of {top}"
        if r.coverage < cfg.policy.min_coverage:
            yield CheckResult(FAIL, "llm logprobs", f"{share}, below policy.min_coverage {cfg.policy.min_coverage}: "
                                                    "such answers are not used")
        else:
            yield CheckResult(OK, "llm logprobs", share)
    elif r.error == NO_YES_NO_ERROR:
        yield CheckResult(FAIL, "llm logprobs", f"no Yes or No among {top}: the model does not answer with Yes "
                                                "or No first (a thinking model needs thinking turned off)")
    else:
        yield CheckResult(FAIL, "llm logprobs", f"{r.error}: the server must return logprobs with top_logprobs")


def _syslog(spec: dict) -> CheckResult:
    host, port, protocol = spec.get("host"), spec.get("port", 514), spec.get("protocol", "udp")
    name = f"syslog {f'[{host}]' if ':' in str(host) else host}:{port}/{protocol}"
    if protocol not in ("udp", "tcp"):
        return CheckResult(FAIL, name, f"protocol must be udp or tcp, not {protocol!r}")
    try:
        addrs = syslog_addresses(str(host), int(port), protocol)
    except (OSError, ValueError, UnicodeError) as e:
        return CheckResult(FAIL, name, f"cannot resolve {host}: {e}")
    if protocol == "tcp":
        return CheckResult(OK, name, f"tries {', '.join(addrs)} in turn" if len(addrs) > 1 else f"sends to {addrs[0]}")
    if len(addrs) > 1:
        return CheckResult(WARN, name, f"{host} resolves to {', '.join(addrs)}; UDP sends to {addrs[0]} and moves on only "
                                       "after a send error, so a receiver listening on another can get nothing, with "
                                       "no error: set host to the receiver's IP address")
    return CheckResult(OK, name, f"sends to {addrs[0]}")


def _indexer(spec: dict, env: Mapping[str, str], ai_fields: frozenset[str] | None) -> Iterator[CheckResult]:
    """`ai_fields`: what the alert indices must map (None: the question pack could not be read)."""
    name = f"indexer {_host_port(str(spec.get('url')))}"
    var = spec.get("password_env") or INDEXER_PASSWORD_ENV
    to_alert = spec.get("write_to_alert", True)
    later = ["login", "search", "write", "ai mapping"] if to_alert else ["login", "write"]
    if not env.get(var):
        yield CheckResult(FAIL, f"{name} password", f"set the indexer password in the {var} environment variable")
        for what in later:
            yield CheckResult(SKIP, f"{name} {what}", "no password")
        return
    yield CheckResult(OK, f"{name} password", f"set in {var}")
    try:
        sink = indexer_sink(spec, env, start_thread=False)
    except (OSError, ValueError) as e:  # e.g. the CA file cannot be read
        yield CheckResult(FAIL, f"{name} login", f"{type(e).__name__}: {e}")
        for what in later[1:]:
            yield CheckResult(SKIP, f"{name} {what}", "login failed")
        return
    try:
        results = sink.check_access(ai_fields or ())
    finally:
        sink.close()
    for status, what, detail in results:
        yield CheckResult(status, f"{name} {what}", detail)
    if to_alert and ai_fields is None:
        yield CheckResult(SKIP, f"{name} ai mapping", "the question pack could not be read")
