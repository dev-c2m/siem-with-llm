"""Shared fixtures. llm_stub: a local HTTP server that mimics an OpenAI-compatible API (no GPU needed)."""

from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

# "Yes" at 8 answer positions: a single question reads the first, questions asked together read one each.
DEFAULT_BODY = json.dumps({"choices": [{"message": {"content": " ".join(["Yes"] * 8)}, "logprobs": {"content": [
    {"token": "Yes" if i == 0 else " Yes",
     "top_logprobs": [{"token": "Yes", "logprob": -0.1}, {"token": "No", "logprob": -2.4}]}
    for i in range(8)]}}]}).encode()


class LLMStub:
    def __init__(self) -> None:
        self.requests: list[dict] = []
        self.headers: list[dict] = []
        self._handler = lambda req: (200, DEFAULT_BODY)
        self.models_body: bytes | None = None  # GET /v1/models response; None means 404
        self.props_body: bytes | None = None  # GET /props response (llama.cpp); None means 404
        self.get_paths: list[str] = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                try:
                    req = json.loads(body)
                except ValueError:
                    req = {"_raw": body.decode("utf-8", "replace")}
                stub.requests.append(req)
                stub.headers.append(dict(self.headers))
                status, out = stub._handler(req)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def do_GET(self):  # noqa: N802
                stub.get_paths.append(self.path)
                body = {"/v1/models": stub.models_body, "/props": stub.props_body}.get(self.path)
                if body is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def set_handler(self, fn) -> None:
        self._handler = fn

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def llm_stub():
    stub = LLMStub()
    yield stub
    stub.close()


@pytest.fixture
def not_http_url():
    """Base URL of a server that answers every request with a line that is not HTTP (another service on the port)."""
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
    yield f"http://127.0.0.1:{srv.getsockname()[1]}"
    srv.close()
