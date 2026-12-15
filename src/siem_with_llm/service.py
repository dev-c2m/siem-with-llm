"""Wires the service together: store, worker thread and ingest API server."""

from __future__ import annotations

import logging
import os
import random
import threading
import time
from datetime import datetime, timezone
from collections.abc import Callable, Iterable
from collections.abc import Mapping as MappingABC
from http.server import ThreadingHTTPServer
from pathlib import Path

from .api import ServiceApp, make_http_server
from .backends.openai_compat import OpenAICompatBackend
from .config import Config, ServiceConfig, check_bind_security
from .engine import Judge
from .enrich import Enricher, load_block_exempt_cidrs
from .mapping import Mapping, load_mapping
from .metrics import Counters
from .modes import RuleModes
from .outputs import FeedbackTarget, OutputSink, build_sinks, feedback_targets
from .questions import load_pack
from .store import Store
from .worker import Worker

log = logging.getLogger(__name__)


DEFAULT_CONCURRENCY = 4
MAX_AUTO_CONCURRENCY = 64  # one thread per slot: a misreporting server must not get thousands


def resolve_concurrency(value: int | str, backend: OpenAICompatBackend) -> int:
    """A number is used as is; "auto" asks the LLM server how many requests it runs at once."""
    if value != "auto":
        return int(value)
    slots = backend.discover_slots()
    if slots is None:
        log.info("could not read the LLM server's slot count; using %d (set llm.concurrency to change it)",
                 DEFAULT_CONCURRENCY)
        return DEFAULT_CONCURRENCY
    if slots > MAX_AUTO_CONCURRENCY:
        log.warning("LLM server reports %d slots; using %d (set llm.concurrency to change it)",
                    slots, MAX_AUTO_CONCURRENCY)
        return MAX_AUTO_CONCURRENCY
    log.info("LLM server reports %d slots", slots)
    return slots


def build_backend(cfg: Config, env: MappingABC[str, str] | None = None) -> OpenAICompatBackend:
    return OpenAICompatBackend(cfg.llm.base_url, model=cfg.llm.model, api_key=cfg.llm.api_key(env),
                               timeout_s=float(cfg.llm.timeout_s), top_logprobs=int(cfg.llm.top_logprobs))


def build_enricher(cfg: Config) -> Enricher:
    return Enricher(load_block_exempt_cidrs(cfg.block_exempt_cidrs_file), window_s=cfg.src_window_s)


def build_judge(cfg: Config, seed: int | None = None, env: MappingABC[str, str] | None = None) -> Judge:
    """Builds the judge from the config. Asks the LLM server for its model name and slots but works without."""
    backend = build_backend(cfg, env)
    backend.discover_model_name()
    concurrency = resolve_concurrency(cfg.llm.concurrency, backend)
    return Judge(load_pack(cfg.question_pack), backend, build_enricher(cfg), cfg.policy,
                 concurrency=concurrency, rng=random.Random(seed), batch_questions=cfg.llm.batch_questions)


def with_indexer_sources(outputs: Iterable[dict], mappings: dict[str, Mapping]) -> tuple[dict, ...]:
    """A wazuh_indexer output without `sources` gets the sources whose mapping is for Wazuh alerts."""
    wazuh = [name for name, m in mappings.items() if m.source_siem == "wazuh"]
    return tuple(dict(o, sources=wazuh) if o.get("type") == "wazuh_indexer" and "sources" not in o else o
                 for o in outputs)


def feedback_targets_for(cfg: Config) -> list[FeedbackTarget]:
    """The indexer outputs that write analyst labels into alerts, as the service builds them. Needs no
    password: labels go through the database, and the running service sends them."""
    specs = cfg.outputs
    if any(o.get("type") == "wazuh_indexer" and "sources" not in o for o in specs):
        specs = with_indexer_sources(specs, {name: load_mapping(path) for name, path in cfg.sources.items()})
    return feedback_targets(specs)


def stall_seconds(llm_timeout_s: float, n_questions: int) -> float:
    """How long a worker pass may take before it counts as stuck: each worker thread asks two alerts'
    questions one after another, and every question may run into the LLM timeout."""
    return llm_timeout_s * n_questions * 2 + 60


class ServiceMonitor:
    """What /healthz and /metrics report about the parts that can fail without stopping the service."""

    def __init__(self, worker, sinks: Iterable[OutputSink], store: Store, stall_s: float,
                 monotonic: Callable[[], float] = time.monotonic):
        self.worker, self.sinks, self.store = worker, list(sinks), store
        self.stall_s, self.monotonic = stall_s, monotonic

    def problems(self) -> list[str]:
        out = []
        if self.worker.llm_up is False:
            out.append("llm server not answering")
        if self.monotonic() - self.worker.last_pass_at > self.stall_s:
            out.append("worker stalled")
        try:
            self.store.set_meta("health_check", datetime.now(timezone.utc).isoformat())
        except Exception:  # noqa: BLE001 - any failure to write means the queue cannot move
            out.append("database not writable")
        for sink in self.sinks:
            check = getattr(sink, "problem", None)
            problem = check() if callable(check) else None
            if problem:
                out.append(problem)
        return out

    def _sink_stats(self) -> list[dict]:
        return [s.stats() for s in self.sinks if callable(getattr(s, "stats", None))]

    def gauges(self) -> dict[str, float]:
        g = {"siem_with_llm_worker_last_pass_seconds": round(self.monotonic() - self.worker.last_pass_at, 3)}
        if self.worker.llm_up is not None:
            g["siem_with_llm_llm_up"] = 1 if self.worker.llm_up else 0
        stats = self._sink_stats()
        if stats:
            g["siem_with_llm_output_pending"] = sum(st["pending"] for st in stats)
            g["siem_with_llm_output_oldest_seconds"] = max(st["oldest_s"] for st in stats)
        return g

    def counters(self) -> dict[str, float]:
        stats = self._sink_stats()
        if not stats:
            return {}
        return {"siem_with_llm_output_given_up_total": sum(st["given_up"] for st in stats),
                "siem_with_llm_output_dropped_total": sum(st["dropped"] for st in stats)}


class ServiceLockError(OSError):
    """Another service already uses this database."""


class DbLock:
    """An OS lock on <db>.lock held while the service runs. Two services on one queue would judge and send
    every alert twice. The OS drops the lock when the process dies, so a crash leaves nothing to clean up.
    CLI commands do not take it: they may run next to the service."""

    def __init__(self, db_path: str | Path):
        self.path = Path(f"{db_path}.lock")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._f = open(self.path, "a+b")
        try:
            if os.name == "nt":
                import msvcrt
                self._f.seek(0)
                msvcrt.locking(self._f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            self._f.close()
            raise ServiceLockError(f"another siem-with-llm service is using {db_path} (lock: {self.path})") from e

    def release(self) -> None:
        if self._f.closed:
            return
        try:
            if os.name == "nt":
                import msvcrt
                self._f.seek(0)
                msvcrt.locking(self._f.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass  # closing the file drops the lock anyway
        self._f.close()


def open_store(svc: ServiceConfig) -> Store:
    Path(svc.db_path).parent.mkdir(parents=True, exist_ok=True)
    return Store(svc.db_path)


class Service:
    def __init__(self, cfg: Config, env: MappingABC[str, str] | None = None):
        svc = cfg.service
        if svc is None:
            raise ValueError("Config.service is missing (use a config from load_config)")
        check_bind_security(svc, env)  # before opening anything else
        self.cfg = cfg
        mappings = {name: load_mapping(path) for name, path in cfg.sources.items()}
        self._lock = DbLock(svc.db_path)
        try:
            judge = build_judge(cfg, env=env)
            self.store = open_store(svc)
        except Exception:
            self._lock.release()
            raise
        outputs = with_indexer_sources(cfg.outputs, mappings)
        try:
            sinks = build_sinks(outputs, env, store=self.store)
        except Exception:
            self.store.close()
            self._lock.release()
            raise
        self.modes = RuleModes(self.store, cfg.promotion, cfg.pinned_observe)
        self.counters = Counters()
        self._sinks = sinks
        self.worker = Worker(self.store, judge, mappings, self.modes, sinks, self.counters,
                             # two rounds per batch keep the server's slots busy while a batch is saved
                             batch_size=2 * judge.concurrency, max_age_s=int(svc.max_age_s),
                             verdict_labels=cfg.verdict_labels, retention_days=int(svc.retention_days))
        stall_s = stall_seconds(float(cfg.llm.timeout_s), len(judge.pack.questions))
        self.app = ServiceApp(self.store, mappings, self.modes, self.counters, svc.ingest_key(env),
                              max_body_bytes=int(svc.max_body_bytes), max_queue=int(svc.max_queue),
                              verdict_labels=cfg.verdict_labels,
                              monitor=ServiceMonitor(self.worker, sinks, self.store, stall_s),
                              feedback_targets=feedback_targets(outputs))
        self._stop = threading.Event()
        self._http: ThreadingHTTPServer | None = None
        self._threads: list[threading.Thread] = []

    @property
    def address(self) -> tuple[str, int]:
        if self._http is None:
            return (self.cfg.service.host, int(self.cfg.service.port))
        host, port = self._http.server_address[:2]
        return (str(host), int(port))

    def start(self) -> None:
        n = self.store.reset_processing()
        if n:
            log.info("requeued %d events left in processing by the previous run", n)
        svc = self.cfg.service
        self._http = make_http_server(self.app, svc.host, int(svc.port))
        worker = threading.Thread(target=self.worker.run, args=(self._stop,), name="siem-with-llm-worker",
                                  daemon=True)
        http = threading.Thread(target=self._http.serve_forever, name="siem-with-llm-http", daemon=True)
        self._threads = [worker, http]
        worker.start()
        http.start()

    def stop(self, timeout_s: float = 5.0) -> None:
        if self._http is not None:
            self._http.shutdown()
            self._http.server_close()
        self._stop.set()
        worker_done = True
        for t in self._threads:
            t.join(timeout_s)
            worker_done = worker_done and not t.is_alive()
        for sink in self._sinks:
            try:
                sink.close()
            except Exception:  # noqa: BLE001
                log.warning("failed to close output: %s", sink.name)
        if worker_done:
            self.store.close()
            self._lock.release()
        else:
            # Keep the lock too: the worker may still write, and a new service must not start next to it.
            log.warning("worker did not stop within %.1fs; leaving the store open", timeout_s)
