"""P(Yes) from the logprobs of an OpenAI-compatible API (llama.cpp llama-server, vLLM, ...).

No text is generated: only the candidates for the first token (max_tokens=1, temperature=0, logprobs).
"""

from __future__ import annotations

import http.client
import json
import math
import time
import urllib.error
import urllib.request

from ..models import ProbeResult

# Bypass system proxies: alert content must not leak to a corporate proxy, and local servers stay reachable.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _norm(token: str) -> str:
    return token.strip().rstrip(".").lower()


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

    def _body(self, messages: list[dict]) -> bytes:
        body: dict = {
            "messages": messages,
            "max_tokens": 1,
            "temperature": 0,
            "logprobs": True,
            "top_logprobs": self._top_logprobs,
            "chat_template_kwargs": {"enable_thinking": False},
        }
        if self._model:
            body["model"] = self._model
        return json.dumps(body, ensure_ascii=False).encode("utf-8")

    def probe(self, messages: list[dict]) -> ProbeResult:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        req = urllib.request.Request(self._url, data=self._body(messages), headers=headers, method="POST")
        t0 = time.perf_counter()

        def fail(msg: str, retryable: bool = False) -> ProbeResult:
            return ProbeResult(p_yes=None, coverage=0.0,
                               latency_ms=(time.perf_counter() - t0) * 1000, error=msg, retryable=retryable)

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
            top = data["choices"][0]["logprobs"]["content"][0]["top_logprobs"]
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
        except (ValueError, KeyError, IndexError, TypeError, OverflowError) as e:
            return fail(f"bad response: {type(e).__name__}: {e}")

        total = p_yes + p_no
        if total <= 0.0:
            return ProbeResult(p_yes=None, coverage=0.0, latency_ms=latency_ms,
                               error="no yes/no token in top_logprobs")
        return ProbeResult(p_yes=p_yes / total, coverage=total, latency_ms=latency_ms)
