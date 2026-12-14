import json
import math
import time

import pytest

from siem_with_llm.backends.fake import FakeBackend
from siem_with_llm.backends.openai_compat import OpenAICompatBackend

MSGS = [{"role": "user", "content": "q"}]


def tl(*pairs):
    return json.dumps({"choices": [{"message": {"content": pairs[0][0]}, "logprobs": {"content": [
        {"top_logprobs": [{"token": t, "logprob": lp} for t, lp in pairs]}]}}]}).encode()


def test_request_body_and_probability(llm_stub):
    b = OpenAICompatBackend(llm_stub.url, model="m", api_key="k")
    r = b.probe(MSGS)
    expected = math.exp(-0.1) / (math.exp(-0.1) + math.exp(-2.4))
    assert abs(r.p_yes - expected) < 1e-9 and r.error is None
    assert abs(r.coverage - (math.exp(-0.1) + math.exp(-2.4))) < 1e-9
    req = llm_stub.requests[0]
    assert req["max_tokens"] == 1 and req["temperature"] == 0 and req["logprobs"] is True
    assert req["top_logprobs"] == 20 and req["chat_template_kwargs"] == {"enable_thinking": False}
    assert req["model"] == "m" and req["messages"] == MSGS
    assert llm_stub.headers[0]["Authorization"] == "Bearer k"


def test_no_api_key_no_auth_header(llm_stub):
    b = OpenAICompatBackend(llm_stub.url)
    b.probe(MSGS)
    assert "Authorization" not in llm_stub.headers[0] and "model" not in llm_stub.requests[0]
    assert b.model_name == "unknown"


def test_discover_model_name(llm_stub):
    assert OpenAICompatBackend(llm_stub.url).discover_model_name() == "unknown"  # a 404 is not fatal
    llm_stub.models_body = json.dumps({"data": [{"id": "/models/qwen-test.gguf"}]}).encode()
    assert OpenAICompatBackend(llm_stub.url).discover_model_name() == "qwen-test.gguf"
    assert OpenAICompatBackend(llm_stub.url, model="m").discover_model_name() == "m"


def test_token_variants_and_missing(llm_stub):
    b = OpenAICompatBackend(llm_stub.url)
    llm_stub.set_handler(lambda req: (200, tl((" Yes", -0.5), ("YES.", -1.0), ("no", -3.0))))
    r = b.probe(MSGS)
    py, pn = math.exp(-0.5) + math.exp(-1.0), math.exp(-3.0)
    assert abs(r.p_yes - py / (py + pn)) < 1e-9
    llm_stub.set_handler(lambda req: (200, tl(("Sure", -0.01), ("I", -5.0))))
    r = b.probe(MSGS)
    assert r.p_yes is None and r.coverage == 0.0 and "yes/no" in r.error


def test_server_errors_become_invalid_probe(llm_stub):
    b = OpenAICompatBackend(llm_stub.url, timeout_s=0.5)
    llm_stub.set_handler(lambda req: (500, b"boom"))
    r = b.probe(MSGS)
    assert r.p_yes is None and "500" in r.error
    llm_stub.set_handler(lambda req: (200, b"not json"))
    assert b.probe(MSGS).p_yes is None
    llm_stub.set_handler(lambda req: (200, b'{"choices": []}'))
    assert b.probe(MSGS).p_yes is None
    dead = OpenAICompatBackend("http://127.0.0.1:9", timeout_s=0.5)
    r = dead.probe(MSGS)
    assert r.p_yes is None and r.error


def test_slow_server_times_out(llm_stub):
    def slow(req):
        time.sleep(1.0)
        return 200, tl(("Yes", -0.1))

    llm_stub.set_handler(slow)
    r = OpenAICompatBackend(llm_stub.url, timeout_s=0.2).probe(MSGS)
    assert r.p_yes is None and r.error and r.latency_ms < 900


def test_fake_backend():
    assert FakeBackend(lambda m: 0.8).probe(MSGS).p_yes == 0.8

    def boom(m):
        raise RuntimeError("down")

    r = FakeBackend(boom).probe(MSGS)
    assert r.p_yes is None and r.error == "down"


def test_discover_slots_reads_llama_props(llm_stub):
    llm_stub.props_body = json.dumps({"total_slots": 6, "build_info": "b1"}).encode()
    assert OpenAICompatBackend(llm_stub.url).discover_slots() == 6


@pytest.mark.parametrize("props", [None, b"{}", b'{"total_slots": 0}', b'{"total_slots": "4"}',
                                   b'{"total_slots": true}', b"not json", b"[]"])
def test_discover_slots_is_none_when_unknown(llm_stub, props):
    llm_stub.props_body = props
    assert OpenAICompatBackend(llm_stub.url).discover_slots() is None


def test_discover_slots_without_a_server():
    assert OpenAICompatBackend("http://127.0.0.1:9", timeout_s=1).discover_slots() is None


def test_discovery_on_a_server_that_is_not_http(not_http_url):
    backend = OpenAICompatBackend(not_http_url, timeout_s=2)
    assert backend.discover_slots() is None
    assert backend.discover_model_name() == backend.model_name


@pytest.mark.parametrize("status,retryable", [(500, True), (502, True), (503, True), (429, True),
                                              (400, False), (404, False)])
def test_http_errors_say_whether_a_retry_can_help(llm_stub, status, retryable):
    llm_stub.set_handler(lambda req: (status, b"x"))
    assert OpenAICompatBackend(llm_stub.url, timeout_s=0.5).probe(MSGS).retryable is retryable


def test_unreachable_or_slow_server_is_retryable_but_a_bad_answer_is_not(llm_stub):
    assert OpenAICompatBackend("http://127.0.0.1:9", timeout_s=0.5).probe(MSGS).retryable

    def slow(req):
        time.sleep(1.0)
        return 200, tl(("Yes", -0.1))

    llm_stub.set_handler(slow)
    assert OpenAICompatBackend(llm_stub.url, timeout_s=0.2).probe(MSGS).retryable
    llm_stub.set_handler(lambda req: (200, b"not json"))
    assert not OpenAICompatBackend(llm_stub.url).probe(MSGS).retryable
    llm_stub.set_handler(lambda req: (200, tl(("maybe", -0.1))))
    r = OpenAICompatBackend(llm_stub.url).probe(MSGS)
    assert r.error and not r.retryable


def test_fake_backend_connection_errors_are_retryable():
    def refused(m):
        raise ConnectionRefusedError("refused")

    assert FakeBackend(refused).probe(MSGS).retryable
    assert not FakeBackend(lambda m: (_ for _ in ()).throw(RuntimeError("bug"))).probe(MSGS).retryable


@pytest.mark.parametrize("pairs", [
    [("Yes", float("nan")), ("No", -1.0)],
    [("Yes", -0.1), ("No", float("nan"))],
    [("Yes", float("inf")), ("No", -1.0)],
    [("Yes", float("-inf")), ("No", float("nan"))],
    [("Yes", 1000.0), ("No", -1.0)],  # math.exp overflows
    [("Yes", 709.5), ("yes", 709.5), ("No", -1.0)],  # each term is finite, the sum is not
])
def test_non_finite_logprobs_are_a_bad_response(llm_stub, pairs):
    llm_stub.set_handler(lambda req: (200, tl(*pairs)))
    r = OpenAICompatBackend(llm_stub.url).probe(MSGS)
    assert r.p_yes is None and r.coverage == 0.0
    assert r.error.startswith("bad response") and r.retryable is False


def test_non_finite_logprob_of_another_token_is_ignored(llm_stub):
    llm_stub.set_handler(lambda req: (200, tl(("Yes", -0.1), ("maybe", float("nan")), ("No", -2.0))))
    r = OpenAICompatBackend(llm_stub.url).probe(MSGS)
    assert r.error is None and 0.0 < r.p_yes < 1.0


def test_minus_infinity_logprob_is_probability_zero(llm_stub):
    llm_stub.set_handler(lambda req: (200, tl(("Yes", -0.1), ("No", float("-inf")))))
    r = OpenAICompatBackend(llm_stub.url).probe(MSGS)
    assert r.error is None and r.p_yes == 1.0
