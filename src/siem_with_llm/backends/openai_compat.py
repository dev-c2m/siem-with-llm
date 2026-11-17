"""OpenAI 호환 API(llama.cpp llama-server, vLLM 등)의 logprobs로 P(Yes)를 계산한다.

글을 쓰게 하지 않고 첫 토큰 1개의 후보 확률만 받는다: max_tokens=1, temperature=0, logprobs.
"""

from __future__ import annotations

import json
import math
import time
import urllib.error
import urllib.request

from ..models import ProbeResult

# 시스템 프록시를 거치지 않는다: 알림 내용이 사내 프록시 등으로 새지 않게 하고, 로컬 서버 연결이 꼬이지 않게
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
        """model을 비워 뒀으면 서버의 /v1/models에서 첫 모델 이름을 가져온다 (측정 기록용). 실패하면 그대로."""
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
        except (urllib.error.URLError, OSError, ValueError, KeyError, IndexError, TypeError):
            pass
        return self.model_name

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

        def fail(msg: str) -> ProbeResult:
            return ProbeResult(p_yes=None, coverage=0.0,
                               latency_ms=(time.perf_counter() - t0) * 1000, error=msg)

        try:
            with _OPENER.open(req, timeout=self._timeout_s) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:
            detail = e.read(200).decode("utf-8", "replace") if e.fp else ""
            return fail(f"HTTP {e.code}: {detail}".strip())
        except (urllib.error.URLError, OSError) as e:  # 연결 실패, 타임아웃
            return fail(f"connection error: {getattr(e, 'reason', e)}")
        latency_ms = (time.perf_counter() - t0) * 1000

        try:
            data = json.loads(raw)
            top = data["choices"][0]["logprobs"]["content"][0]["top_logprobs"]
            p_yes = p_no = 0.0
            for cand in top:
                tok = _norm(str(cand["token"]))
                if tok == "yes":
                    p_yes += math.exp(float(cand["logprob"]))
                elif tok == "no":
                    p_no += math.exp(float(cand["logprob"]))
        except (ValueError, KeyError, IndexError, TypeError) as e:
            return fail(f"bad response: {type(e).__name__}: {e}")

        total = p_yes + p_no
        if total <= 0.0:
            return ProbeResult(p_yes=None, coverage=0.0, latency_ms=latency_ms,
                               error="no yes/no token in top_logprobs")
        return ProbeResult(p_yes=p_yes / total, coverage=total, latency_ms=latency_ms)
