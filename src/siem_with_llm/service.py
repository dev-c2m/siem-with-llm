"""Wires the service together: store, worker thread and ingest API server."""

from __future__ import annotations

import logging
import random
import threading
from collections.abc import Mapping as MappingABC
from http.server import ThreadingHTTPServer
from pathlib import Path

from .api import ServiceApp, make_http_server
from .backends.openai_compat import OpenAICompatBackend
from .config import Config, ServiceConfig, check_bind_security
from .engine import Judge
from .enrich import Enricher, load_partner_cidrs
from .mapping import load_mapping
from .metrics import Counters
from .modes import RuleModes
from .outputs import build_sinks
from .questions import load_pack
from .store import Store
from .worker import Worker

log = logging.getLogger(__name__)


def build_judge(cfg: Config, seed: int | None = None, env: MappingABC[str, str] | None = None) -> Judge:
    """Builds the judge from the config. Asks the LLM server for its model name but works without it."""
    backend = OpenAICompatBackend(cfg.llm.base_url, model=cfg.llm.model, api_key=cfg.llm.api_key(env),
                                  timeout_s=float(cfg.llm.timeout_s), top_logprobs=int(cfg.llm.top_logprobs))
    backend.discover_model_name()
    enricher = Enricher(load_partner_cidrs(cfg.partner_cidrs_file), window_s=cfg.src_window_s)
    return Judge(load_pack(cfg.question_pack), backend, enricher, cfg.policy,
                 concurrency=int(cfg.llm.concurrency), rng=random.Random(seed))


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
        judge = build_judge(cfg, env=env)
        sinks = build_sinks(cfg.outputs, env)
        try:
            self.store = open_store(svc)
        except Exception:
            for s in sinks:
                s.close()
            raise
        self.modes = RuleModes(self.store, cfg.promotion, cfg.pinned_observe)
        self.counters = Counters()
        self._sinks = sinks
        self.worker = Worker(self.store, judge, mappings, self.modes, sinks, self.counters,
                             batch_size=int(svc.batch_size), max_age_s=int(svc.max_age_s))
        self.app = ServiceApp(self.store, mappings, self.modes, self.counters, svc.ingest_key(env),
                              max_body_bytes=int(svc.max_body_bytes), max_queue=int(svc.max_queue))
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
        else:
            log.warning("worker did not stop within %.1fs; leaving the store open", timeout_s)
