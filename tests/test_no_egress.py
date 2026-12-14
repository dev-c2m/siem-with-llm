"""No egress: the service, the CLI and the Wazuh integration script reach only the configured targets.

Each runs in a child process with a PEP 578 audit hook that logs every socket call made from Python, name
lookups included. Everything listens on 127.0.0.1, so a connection anywhere else is a leak.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import siem_with_llm
from siem_with_llm.outputs import SHIPPED_PROB_KEYS, ai_field_paths

ROOT = Path(__file__).parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "wazuh"
KEY = "test-ingest-key-0123456789"
LOOPBACK = "127.0.0.1"

BOOT = r'''
import json, runpy, sys, threading
log = open(sys.argv[1], "a", encoding="utf-8", buffering=1)
lock = threading.Lock()
WATCHED = ("socket.", "subprocess.", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.startfile")
LOCAL = ("socket.__new__", "socket.gethostname")  # no traffic

def target(event, args):
    if event in ("socket.connect", "socket.sendto", "socket.sendmsg", "socket.bind"):
        return list(args[1][:2]) if isinstance(args[1], tuple) else args[1]
    if event == "socket.getaddrinfo":
        return [args[0], args[1]]
    return list(args[:1])

def hook(event, args):
    if event.startswith(WATCHED) and event not in LOCAL:
        line = json.dumps({"event": event, "target": target(event, args)}, default=repr)
        with lock:
            log.write(line + "\n")

sys.addaudithook(hook)
if sys.argv[2] == "script":
    sys.argv = sys.argv[3:]
    runpy.run_path(sys.argv[0], run_name="__main__")
else:
    from siem_with_llm.cli import main
    for args in json.loads(sys.argv[2]):
        print("exit", main(args), flush=True)
'''

LLM_BODY = json.dumps({"choices": [{"logprobs": {"content": [{"top_logprobs": [
    {"token": "Yes", "logprob": -0.1}, {"token": "No", "logprob": -2.4}]}]}}]}).encode()


def _reply(handler: BaseHTTPRequestHandler, obj) -> None:
    body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class Targets:
    """Loopback stand-ins for every output and the LLM; counts what each received."""

    def __init__(self) -> None:
        self.got = {"llm": 0, "bulk": 0, "udp": 0, "tcp": 0}
        me = self

        class LLM(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                me.got["llm"] += 1
                _reply(self, LLM_BODY)

            def do_GET(self):  # noqa: N802
                _reply(self, {"total_slots": 2} if self.path == "/props" else {"data": [{"id": "m"}]})

            def log_message(self, *args):
                pass

        class Indexer(BaseHTTPRequestHandler):
            def _any(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8")
                heads = [json.loads(x) for x in raw.splitlines() if x.strip()][0::2]
                if self.path.startswith("/_msearch"):
                    _reply(self, {"responses": [{"hits": {"hits": [{"_index": "wazuh-alerts-4.x-2026.11.02",
                                                                    "_id": f"d{n}"}]}} for n in range(len(heads))]})
                elif "/_mapping/field/" in self.path:
                    fields = {f: {} for f in ai_field_paths(SHIPPED_PROB_KEYS)}
                    _reply(self, {"wazuh-alerts-4.x-2026.11.02": {"mappings": fields}})
                elif self.path.startswith("/_bulk"):
                    me.got["bulk"] += len(heads)
                    _reply(self, {"errors": False, "items": [{"update": dict(h["update"], status=200)} for h in heads]})
                else:
                    _reply(self, {"user_name": "siem-with-llm", "roles": []})

            do_GET = do_POST = _any

            def log_message(self, *args):
                pass

        self.servers = [ThreadingHTTPServer((LOOPBACK, 0), LLM), ThreadingHTTPServer((LOOPBACK, 0), Indexer)]
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((LOOPBACK, 0))
        self.tcp = socket.create_server((LOOPBACK, 0))
        for srv in self.servers:
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        threading.Thread(target=self._udp, daemon=True).start()
        threading.Thread(target=self._tcp, daemon=True).start()
        self.llm, self.indexer = (s.server_address[1] for s in self.servers)
        self.syslog_udp, self.syslog_tcp = self.udp.getsockname()[1], self.tcp.getsockname()[1]

    def _udp(self):
        while True:
            try:
                self.udp.recv(65536)
            except OSError:
                return
            self.got["udp"] += 1

    def _tcp(self):
        try:
            conn, _ = self.tcp.accept()
            with conn:
                while data := conn.recv(65536):
                    self.got["tcp"] += len(data)
        except OSError:  # closed, or the killed service reset the connection
            return

    def close(self):
        for srv in self.servers:
            srv.shutdown()
            srv.server_close()
        self.udp.close()
        self.tcp.close()


def write_config(tmp_path: Path, t: Targets) -> Path:
    cfg = {
        "llm": {"base_url": f"http://{LOOPBACK}:{t.llm}", "timeout_s": 5},
        "question_pack": (ROOT / "question_packs" / "web.yaml").as_posix(),
        "sources": {"generic": (ROOT / "mappings" / "generic.yaml").as_posix(),
                    "wazuh": (ROOT / "mappings" / "wazuh.yaml").as_posix()},
        "service": {"host": LOOPBACK, "port": 0, "db_path": "s.db"},
        "outputs": [
            {"type": "jsonl", "path": "out/j.jsonl"},
            {"type": "syslog", "host": LOOPBACK, "port": t.syslog_udp, "protocol": "udp"},
            {"type": "syslog", "host": LOOPBACK, "port": t.syslog_tcp, "protocol": "tcp"},
            {"type": "wazuh_indexer", "url": f"http://{LOOPBACK}:{t.indexer}", "username": "siem-with-llm"},
        ],
    }
    p = tmp_path / "cfg.json"  # YAML is a superset of JSON
    p.write_text(json.dumps(cfg), encoding="utf-8")
    return p



# A dead-end proxy: a client that honors proxy settings sends alerts here and fails the test.
DEAD_PROXY = f"http://{LOOPBACK}:9"
PROXY_ENV = {"HTTP_PROXY": DEAD_PROXY, "HTTPS_PROXY": DEAD_PROXY, "http_proxy": DEAD_PROXY,
             "https_proxy": DEAD_PROXY, "NO_PROXY": "", "no_proxy": ""}


def child(tmp_path: Path, audit: Path, *args: str) -> subprocess.Popen:
    paths = [str(Path(siem_with_llm.__file__).parents[1]), os.environ.get("PYTHONPATH", "")]
    env = dict(os.environ, SIEM_WITH_LLM_INGEST_KEY=KEY, SIEM_WITH_LLM_INDEXER_PASSWORD="pw",
               SIEM_WITH_LLM_SPOOL_DIR=str(tmp_path / "spool"), PYTHONPATH=os.pathsep.join(filter(None, paths)),
               PYTHONIOENCODING="utf-8", **PROXY_ENV)
    env.pop("SIEM_WITH_LLM_URL", None)
    return subprocess.Popen([sys.executable, "-c", BOOT, str(audit), *args], cwd=tmp_path, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")


def post(port: int, path: str, body: bytes) -> int:
    req = urllib.request.Request(f"http://{LOOPBACK}:{port}{path}", data=body, method="POST",
                                 headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10) as resp:
        return resp.status


def get(port: int, path: str) -> int:
    req = urllib.request.Request(f"http://{LOOPBACK}:{port}{path}", headers={"Authorization": f"Bearer {KEY}"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10) as resp:
        return resp.status


def read_events(audit: Path) -> list[dict]:
    if not audit.exists():
        return []
    # the child may be writing: a last line without its newline is not finished yet
    return [json.loads(line) for line in audit.read_text(encoding="utf-8").split("\n")[:-1]]


def outside(events: list[dict], allowed: set[tuple[str, int]], bind_ok: set[tuple[str, int]] = frozenset()):
    """Events that reach anything but the allowed (host, port) pairs, any name lookup and any new process."""
    bad = []
    for ev in events:
        name, tgt = ev["event"], ev["target"]
        hp = (str(tgt[0]), int(tgt[1])) if isinstance(tgt, list) and len(tgt) == 2 and tgt[1] is not None else None
        if name in ("socket.connect", "socket.sendto", "socket.sendmsg", "socket.getaddrinfo"):
            if hp not in allowed:
                bad.append(ev)
        elif name == "socket.bind":
            if hp not in bind_ok:
                bad.append(ev)
        else:  # gethostbyname, gethostbyaddr, getnameinfo, subprocess.Popen, os.system, ...
            bad.append(ev)
    return bad


class Child:
    """A child process under the audit hook that fails the test as soon as it leaks or dies early."""

    def __init__(self, tmp_path: Path, name: str, allowed: set, *args: str, bind_ok: set = frozenset()):
        self.name, self.allowed, self.bind_ok = name, allowed, bind_ok
        self.audit = tmp_path / f"{name}.jsonl"
        self.proc = child(tmp_path, self.audit, *args)
        self.output: list[str] = []
        threading.Thread(target=lambda: self.output.extend(self.proc.stdout), daemon=True).start()

    def check(self, running: bool = True) -> None:
        bad = outside(read_events(self.audit), self.allowed, self.bind_ok)
        if bad:
            pytest.fail(f"{self.name} reached beyond its configured targets: {bad}\n{''.join(self.output)}")
        if running and self.proc.poll() is not None:
            pytest.fail(f"{self.name} exited early with {self.proc.returncode}:\n{''.join(self.output)}")

    def wait_until(self, cond, timeout_s: float = 30.0) -> None:
        end = time.monotonic() + timeout_s
        while not cond():
            self.check()
            if time.monotonic() > end:
                pytest.fail(f"timed out waiting on {self.name}:\n{''.join(self.output)}")
            time.sleep(0.05)

    def finish(self, timeout_s: float = 120.0) -> str:
        """Waits for a command that ends by itself."""
        end = time.monotonic() + timeout_s
        while self.proc.poll() is None:
            self.check(running=False)
            if time.monotonic() > end:
                pytest.fail(f"timed out waiting on {self.name}:\n{''.join(self.output)}")
            time.sleep(0.05)
        self.proc.wait()
        time.sleep(0.05)  # let the reader thread take the last lines
        self.check(running=False)
        return "".join(self.output)

    def stop(self) -> None:
        # SIGTERM on POSIX runs the service's normal shutdown, which closes the outputs under the hook too;
        # on Windows terminate() is a hard kill.
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(10)


@pytest.fixture
def targets():
    t = Targets()
    yield t
    t.close()


def test_service_cli_and_integration_reach_only_configured_targets(tmp_path, targets):
    t = targets
    cfg = write_config(tmp_path, t)
    llm, indexer = (LOOPBACK, t.llm), (LOOPBACK, t.indexer)
    udp, tcp = (LOOPBACK, t.syslog_udp), (LOOPBACK, t.syslog_tcp)
    children: list[Child] = []
    try:
        serve = Child(tmp_path, "serve", {llm, indexer, udp, tcp}, json.dumps([["serve", "--config", str(cfg)]]),
                      bind_ok={(LOOPBACK, 0)})
        children.append(serve)
        serve.wait_until(lambda: any(x.startswith("Listening on http://") for x in serve.output))
        port = int(next(x for x in serve.output if x.startswith("Listening on http://")).rsplit(":", 1)[1])

        events = [{"id": f"e{i}", "rule_id": "31103", "src_ip": "203.0.113.5", "url": "/?id=1' or 1=1--",
                   "status": 403} for i in range(2)]
        assert post(port, "/v1/events/generic", json.dumps(events).encode()) == 202
        hook = Child(tmp_path, "hook", {(LOOPBACK, port)}, "script",
                     str(ROOT / "integrations" / "wazuh" / "custom-siem-with-llm.py"), str(FIXTURES / "accesslog.json"),
                     KEY, f"http://{LOOPBACK}:{port}/v1/events/wazuh")
        children.append(hook)
        out = hook.finish(60)
        assert hook.proc.returncode == 0, out
        jsonl = tmp_path / "out" / "j.jsonl"
        serve.wait_until(lambda: jsonl.exists() and len(jsonl.read_text(encoding="utf-8").splitlines()) == 3)
        serve.wait_until(lambda: t.got["bulk"] >= 1 and t.got["udp"] >= 3 and t.got["tcp"] > 0)
        assert get(port, "/healthz") == 200 and get(port, "/metrics") == 200
        feedback = [{"source": "generic", "event_id": "e0", "label": "tp_failed"}]
        assert post(port, "/v1/feedback", json.dumps(feedback).encode()) == 200
        serve.check()
        serve.stop()
        serve.check(running=False)

        csv = tmp_path / "labels.csv"
        csv.write_text("event_id,label,source\ne1,tp_failed,generic\n", encoding="utf-8")
        alert, dataset = str(FIXTURES / "accesslog.json"), str(ROOT / "datasets" / "synthetic-web.jsonl")
        c = str(cfg)
        commands = [["check", "--config", c], ["judge", "--config", c, "--input", dataset, "--source", "generic"],
                    ["eval", "--config", c, "--dataset", dataset, "--source", "generic"],
                    ["mapping", "test", "--config", c, "--source", "wazuh", alert], ["modes", "list", "--config", c],
                    ["modes", "set", "--config", c, "generic", "31103", "prioritize", "--actor", "test"],
                    ["modes", "history", "--config", c], ["feedback", "import", "--config", c, str(csv)]]
        # check resolves the syslog outputs' names
        cli = Child(tmp_path, "cli", {llm, indexer, udp, tcp}, json.dumps(commands))
        children.append(cli)
        out = cli.finish(120)
        assert [x for x in out.splitlines() if x.startswith("exit ")] == ["exit 0"] * len(commands), out
    finally:
        for ch in children:
            ch.stop()

    # the hook saw the traffic, so passing the checks above is not an empty log passing
    served = read_events(serve.audit)
    assert {(e["target"][0], e["target"][1]) for e in served if e["event"] == "socket.connect"} == {llm, indexer, tcp}
    assert {tuple(e["target"]) for e in served if e["event"] == "socket.sendto"} == {udp}
