"""P(Yes) from the logprobs of an OpenAI-compatible API (llama.cpp llama-server, vLLM, ...).

`probe` asks one question and reads only the candidates for the first token (max_tokens=1).
`probe_many` asks several questions in one request: the model answers with one Yes or No per question,
and P(Yes) is read at each answer's position. Always temperature 0 with logprobs.
"""

from __future__ import annotations

import http.client
import json
import math
import time
import urllib.error
import urllib.request

from ..models import NO_YES_NO_ERROR, ProbeResult

# Bypass system proxies: alert content must not leak to a corporate proxy, and local servers stay reachable.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _norm(token: str) -> str:
    return token.strip().rstrip(".,;:").lower()


def _yes_no(top: list) -> tuple[float, float]:
    """P(Yes) and P(No) summed over the token variants among the top candidates of one position."""
    p_yes = p_no = 0.0
    for cand in top:
        tok = _norm(str(cand["token"]))
        if tok not in ("yes", "no"):
            continue
        lp = float(cand["logprob"])
        # json.loads accepts NaN and Infinity; -Infinity is a valid probability of 0.
        if math.isnan(lp) or lp == math.inf:
            raise ValueError(f"non-finite logprob {lp} for {tok!r}")
        if tok == "yes":
            p_yes += math.exp(lp)
        else:
            p_no += math.exp(lp)
    if not math.isfinite(p_yes + p_no):
        raise ValueError("yes/no probabilities overflow")
    return p_yes, p_no


def _result(p_yes: float, p_no: float, latency_ms: float) -> ProbeResult:
    total = p_yes + p_no
    if total <= 0.0:
        return ProbeResult(p_yes=None, coverage=0.0, latency_ms=latency_ms, error=NO_YES_NO_ERROR)
    return ProbeResult(p_yes=p_yes / total, coverage=total, latency_ms=latency_ms)


class OpenAICompatBackend:
    def __init__(self, base_url: str, model: str = "", api_key: str | None = None,
                 timeout_s: float = 30.0, top_logprobs: int = 20):
        self._url = base_url.rstrip("/") + "/v1/chat/completions"
        self._model = model
        self._api_key = api_key
        self._timeout_s = timeout_s
        self._top_logprobs = top_logprobs
        self.model_name = model or "unknown"

    def discover_model_name(self) -> str:
        """If no model is configured, take the first name from /v1/models (for reports). Keeps the old name on failure."""
        if self._model:
            return self.model_name
        url = self._url.rsplit("/chat/completions", 1)[0] + "/models"
        headers = {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}
        try:
            with _OPENER.open(urllib.request.Request(url, headers=headers), timeout=self._timeout_s) as resp:
                data = json.loads(resp.read())
            name = str(data["data"][0]["id"]).replace("\\", "/").rsplit("/", 1)[-1]
            if name:
                self.model_name = name
        except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError, KeyError, IndexError,
                TypeError):
            pass
        return self.model_name

    def discover_slots(self) -> int | None:
        """How many requests the server runs at once, if it says (llama.cpp `/props` total_slots)."""
        url = self._url.rsplit("/v1/chat/completions", 1)[0] + "/props"
        headers = {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}
        try:
            with _OPENER.open(urllib.request.Request(url, headers=headers), timeout=self._timeout_s) as resp:
                slots = json.loads(resp.read()).get("total_slots")
        except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError, AttributeError):
            return None
        return slots if isinstance(slots, int) and not isinstance(slots, bool) and slots >= 1 else None

    def _body(self, messages: list[dict], max_tokens: int = 1) -> bytes:
        body: dict = {
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": 0,
            "logprobs": True,
            "top_logprobs": self._top_logprobs,
            "chat_template_kwargs": {"enable_thinking": False},
        }
        if self._model:
            body["model"] = self._model
        return json.dumps(body, ensure_ascii=False).encode("utf-8")

    def _send(self, body: bytes) -> tuple[dict | None, ProbeResult | None, float]:
        """The parsed response, or a failed ProbeResult; and the latency in ms."""
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        req = urllib.request.Request(self._url, data=body, headers=headers, method="POST")
        t0 = time.perf_counter()

        def fail(msg: str, retryable: bool = False) -> tuple[None, ProbeResult, float]:
            ms = (time.perf_counter() - t0) * 1000
            return None, ProbeResult(p_yes=None, coverage=0.0, latency_ms=ms, error=msg, retryable=retryable), ms

        try:
            with _OPENER.open(req, timeout=self._timeout_s) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:
            detail = e.read(200).decode("utf-8", "replace") if e.fp else ""
            return fail(f"HTTP {e.code}: {detail}".strip(), retryable=e.code == 429 or e.code >= 500)
        except (urllib.error.URLError, OSError) as e:  # connection refused, timeout
            return fail(f"connection error: {getattr(e, 'reason', e)}", retryable=True)
        latency_ms = (time.perf_counter() - t0) * 1000
        try:
            data = json.loads(raw)
        except ValueError as e:
            return None, ProbeResult(p_yes=None, coverage=0.0, latency_ms=latency_ms,
                                     error=f"bad response: {type(e).__name__}: {e}"), latency_ms
        return data, None, latency_ms

    def probe(self, messages: list[dict]) -> ProbeResult:
        data, failed, latency_ms = self._send(self._body(messages))
        if failed is not None:
            return failed
        try:
            p_yes, p_no = _yes_no(data["choices"][0]["logprobs"]["content"][0]["top_logprobs"])
        except (ValueError, KeyError, IndexError, TypeError, OverflowError) as e:
            return ProbeResult(p_yes=None, coverage=0.0, latency_ms=latency_ms,
                               error=f"bad response: {type(e).__name__}: {e}")
        return _result(p_yes, p_no, latency_ms)

    def probe_many(self, messages: list[dict], n: int) -> list[ProbeResult]:
        """Answers to n questions asked in one request, in order. An answer the model did not give comes
        back as "no yes/no answer"; a failed request fails every answer the same way."""
        # One token per answer plus room for separators, so a reply like "Yes, No, ..." still fits.
        data, failed, latency_ms = self._send(self._body(messages, max_tokens=2 * n + 2))
        if failed is not None:
            return [failed] * n
        out: list[ProbeResult] = []
        try:
            for pos in data["choices"][0]["logprobs"]["content"]:
                if len(out) == n:
                    break
                top = pos["top_logprobs"]
                # The generated token; servers that leave it out sample greedily, so it is the top candidate.
                chosen = pos["token"] if "token" in pos else max(
                    top, key=lambda c: float(c["logprob"]), default={"token": ""})["token"]
                if _norm(str(chosen)) in ("yes", "no"):
                    out.append(_result(*_yes_no(top), latency_ms))
        except (ValueError, KeyError, IndexError, TypeError, OverflowError) as e:
            bad = ProbeResult(p_yes=None, coverage=0.0, latency_ms=latency_ms,
                              error=f"bad response: {type(e).__name__}: {e}")
            return [bad] * n
        missing = ProbeResult(p_yes=None, coverage=0.0, latency_ms=latency_ms, error=NO_YES_NO_ERROR)
        return out + [missing] * (n - len(out))
