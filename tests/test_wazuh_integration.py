import ast
import importlib.util
import os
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
                status = rec.status.pop(0) if isinstance(rec.status, list) else rec.status
                self.send_response(status if status is not None else 202)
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
def spool(tmp_path, monkeypatch):
    d = tmp_path / "spool"
    monkeypatch.setenv("SIEM_WITH_LLM_SPOOL_DIR", str(d))
    return d


@pytest.fixture
def mod(spool):
    return load_script()


DOWN = "http://127.0.0.1:9/v1/events/wazuh"


def alert(tmp_path, n):
    p = tmp_path / f"alert{n}.json"
    p.write_text(f'{{"id": "{n}"}}', encoding="utf-8")
    return str(p)


def spooled(spool):
    return sorted(spool.glob("*.json")) if spool.exists() else []


def fill_spool(tmp_path, recorder, mod, ns):
    """Spools alerts through 503 answers (fast, unlike a refused connection on Windows)."""
    recorder.status = 503
    for n in ns:
        assert mod.main(["x", alert(tmp_path, n), "k", recorder.url]) == 1
    recorder.status, recorder.requests[:] = 202, []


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



def test_protocol_error_exits_without_traceback(tmp_path, capsys, mod, not_http_url):
    p = tmp_path / "alert.json"
    p.write_text('{"id": "secret-alert-content"}', encoding="utf-8")
    assert mod.main(["x", str(p), "k", not_http_url + "/v1/events/wazuh"]) == 1
    err = capsys.readouterr().err
    assert "post failed" in err and "secret-alert-content" not in err


def test_unreachable_service_spools_the_alert(tmp_path, spool, capsys, mod):
    assert mod.main(["x", alert(tmp_path, 1), "k", DOWN]) == 1
    [f] = spooled(spool)
    assert f.read_text(encoding="utf-8") == '{"id": "1"}' and "spooled" in capsys.readouterr().err


@pytest.mark.parametrize("status", [429, 500, 503])
def test_retryable_status_spools(tmp_path, spool, recorder, mod, status):
    recorder.status = status
    assert mod.main(["x", alert(tmp_path, 1), "k", recorder.url]) == 1
    assert len(spooled(spool)) == 1


@pytest.mark.parametrize("status", [400, 401, 403, 404, 413])
def test_status_that_cannot_succeed_later_is_not_spooled(tmp_path, spool, recorder, mod, status):
    recorder.status = status
    assert mod.main(["x", alert(tmp_path, 1), "k", recorder.url]) == 1
    assert spooled(spool) == []


def test_success_sends_spooled_alerts_oldest_first(tmp_path, spool, recorder, mod):
    fill_spool(tmp_path, recorder, mod, (1, 2, 3))
    assert mod.main(["x", alert(tmp_path, 4), "k", recorder.url]) == 0
    assert [r["body"] for r in recorder.requests] == [b'{"id": "%d"}' % n for n in (4, 1, 2, 3)]
    assert list(spool.iterdir()) == []


def test_one_run_sends_at_most_the_batch(tmp_path, spool, recorder, mod):
    mod.SPOOL_BATCH = 2
    fill_spool(tmp_path, recorder, mod, range(5))
    mod.main(["x", alert(tmp_path, 9), "k", recorder.url])
    assert len(recorder.requests) == 3 and len(spooled(spool)) == 3


def test_sending_stops_when_the_service_fails_again(tmp_path, spool, recorder, mod):
    fill_spool(tmp_path, recorder, mod, (1, 2, 3))
    recorder.status = [202, 202, 503]
    assert mod.main(["x", alert(tmp_path, 4), "k", recorder.url]) == 0
    assert len(recorder.requests) == 3
    assert [f.read_text(encoding="utf-8") for f in spooled(spool)] == ['{"id": "2"}', '{"id": "3"}']


def test_spooled_alert_rejected_later_is_dropped(tmp_path, spool, recorder, capsys, mod):
    fill_spool(tmp_path, recorder, mod, (1,))
    recorder.status = [202, 400]
    assert mod.main(["x", alert(tmp_path, 2), "k", recorder.url]) == 0
    assert spooled(spool) == [] and "HTTP 400" in capsys.readouterr().err


def test_spool_keeps_the_newest_up_to_the_cap(tmp_path, spool, recorder, capsys, mod):
    mod.SPOOL_MAX = 3
    fill_spool(tmp_path, recorder, mod, range(5))
    assert [f.read_text(encoding="utf-8") for f in spooled(spool)] == ['{"id": "%d"}' % n for n in (2, 3, 4)]
    assert "dropped" in capsys.readouterr().err


def test_alert_left_claimed_by_a_crashed_run_is_sent(tmp_path, spool, recorder, mod):
    fill_spool(tmp_path, recorder, mod, (1,))
    [f] = spooled(spool)
    stuck = f.with_name(f.name + ".12345.sending")
    f.rename(stuck)
    old = time.time() - 3600
    os.utime(stuck, (old, old))
    assert mod.main(["x", alert(tmp_path, 2), "k", recorder.url]) == 0
    assert len(recorder.requests) == 2 and list(spool.iterdir()) == []


def test_spool_folder_is_under_the_wazuh_folder(monkeypatch, mod):
    monkeypatch.delenv("SIEM_WITH_LLM_SPOOL_DIR")
    installed = Path("/var/ossec/integrations/custom-siem-with-llm.py")
    assert mod.spool_dir({}, installed) == Path("/var/ossec/tmp/siem-with-llm-spool")
    assert mod.spool_dir({"SIEM_WITH_LLM_SPOOL_DIR": "/x"}, installed) == Path("/x")
