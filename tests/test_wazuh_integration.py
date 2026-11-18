import ast
import importlib.util
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
SCRIPT = ROOT / "integrations" / "wazuh" / "custom-siem-with-llm.py"
FIXTURE = ROOT / "tests" / "fixtures" / "wazuh" / "accesslog.json"


def load_script():
    spec = importlib.util.spec_from_file_location("wazuh_integration", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Recorder:
    def __init__(self):
        self.requests = []
        self.status = 202
        rec = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                rec.requests.append({"path": self.path, "headers": dict(self.headers.items()), "body": body})
                self.send_response(rec.status)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *args):
                pass

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def recorder():
    r = Recorder()
    yield r
    r.close()


@pytest.fixture
def mod():
    return load_script()


def test_posts_alert_as_is(tmp_path, recorder, mod):
    p = tmp_path / "alert.json"
    p.write_bytes(FIXTURE.read_bytes())
    assert mod.main(["x", str(p), "k123", recorder.url + "/v1/events/wazuh"]) == 0
    req = recorder.requests[0]
    assert req["path"] == "/v1/events/wazuh" and req["headers"]["Authorization"] == "Bearer k123"
    assert req["body"] == FIXTURE.read_bytes() and req["headers"]["Content-Type"] == "application/json"


def test_service_down_exits_quickly(tmp_path, capsys, mod):
    p = tmp_path / "alert.json"
    p.write_text('{"id": "1"}', encoding="utf-8")
    t0 = time.monotonic()
    assert mod.main(["x", str(p), "k", "http://127.0.0.1:9/v1/events/wazuh"]) == 1
    err = capsys.readouterr().err
    assert time.monotonic() - t0 < 6 and "post failed" in err and '"id"' not in err


def test_error_status_is_failure(tmp_path, recorder, capsys, mod):
    recorder.status = 401
    p = tmp_path / "a.json"
    p.write_text("{}", encoding="utf-8")
    assert mod.main(["x", str(p), "", recorder.url]) == 1
    assert "Authorization" not in recorder.requests[0]["headers"] and "401" in capsys.readouterr().err


def test_missing_arguments(capsys, mod):
    assert mod.main(["x"]) == 1 and "usage" in capsys.readouterr().err


def test_script_uses_only_stdlib():
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    names = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    names |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert names <= set(sys.stdlib_module_names) | {"__future__"}


def test_launcher_runs_the_py_file():
    text = (ROOT / "integrations" / "wazuh" / "custom-siem-with-llm").read_text(encoding="utf-8")
    assert text.startswith("#!/bin/sh") and "framework/python/bin/python3" in text and '"$@"' in text


@pytest.fixture
def garbage_server():
    """Answers every request with a line that is not HTTP (a proxy or another service on the port)."""
    import socket

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                conn.recv(65536)
                conn.sendall(b"HELLO NOT HTTP\r\n\r\n")

    threading.Thread(target=serve, daemon=True).start()
    yield f"http://127.0.0.1:{srv.getsockname()[1]}/v1/events/wazuh"
    srv.close()


def test_protocol_error_exits_without_traceback(tmp_path, capsys, mod, garbage_server):
    p = tmp_path / "alert.json"
    p.write_text('{"id": "secret-alert-content"}', encoding="utf-8")
    assert mod.main(["x", str(p), "k", garbage_server]) == 1
    err = capsys.readouterr().err
    assert "post failed" in err and "secret-alert-content" not in err
