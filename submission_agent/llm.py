"""Minimal OpenAI-compatible chat client (stdlib only) with strict guards.

Only used as an optional refinement on top of the rule-based detector:
every failure degrades to the rule result.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request


DEFAULT_MODEL_PREFERENCE = ("deepseek-v4.1-flash", "deepseek-v4-pro", "hy4-flash", "hy4", "glm-5.3-flash", "glm-5.3")



def pick_model(models: list[str]) -> str | None:
    names = [str(m).strip() for m in models if str(m).strip()]
    lowered = {m.lower(): m for m in names}
    for pref in DEFAULT_MODEL_PREFERENCE:
        if pref in lowered:
            return lowered[pref]
    return names[0] if names else None


def reasoning_effort_for(model: str) -> str:
    m = (model or "").lower()
    if m.startswith("glm"):
        return "low"          # glm does not accept "none"
    if m.startswith("deepseek-v4-pro"):
        return "low"          # cannot disable thinking
    return "none"             # deepseek-v4.1-flash / hy4 support none


def price_for(model: str) -> tuple[float, float]:
    """Official price table (元 / 百万 token), with tolerant alias matching."""
    m = (model or "").lower().replace("_", "-")
    aliases = (
        (("deepseek-v4-1-flash", "deepseek-v4.1-flash"), (2.0, 8.0)),
        (("deepseek-v4-pro",), (9.0, 27.0)),
        (("glm-5.3-flash",), (0.8, 2.8)),
        (("glm-5.3",), (8.0, 28.0)),
        (("hy4-flash",), (0.5, 2.0)),
        (("hy4",), (6.0, 18.0)),
    )
    for prefixes, price in aliases:
        if any(m.startswith(p) for p in prefixes):
            return price
    return (2.0, 8.0)


class LLMClient:
    def __init__(self, base_url: str, api_key: str, models: list[str],
                 timeout: float = 45.0, max_calls: int = 60, deadline: float | None = None,
                 max_prompt_chars: int = 14000, budget_yuan: float = 1.5):
        self.base_url = (base_url or "").strip()
        self.api_key = (api_key or "").strip()
        self.model = pick_model(models or [])
        self.timeout = timeout
        self.max_calls = max_calls
        self.deadline = deadline
        self.max_prompt_chars = max_prompt_chars
        self.calls = 0
        self.failures = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.budget_yuan = budget_yuan
        self.usage_estimated = 0

    def available(self) -> bool:
        return bool(self.base_url and self.api_key and self.model)

    def cost_yuan(self) -> float:
        pin, pout = price_for(self.model)
        return (self.prompt_tokens * pin + self.completion_tokens * pout) / 1_000_000.0

    def _endpoint(self) -> str:
        url = self.base_url.rstrip("/")
        if url.endswith("/chat/completions"):
            return url
        if url.endswith("/v1"):
            return url + "/chat/completions"
        return url + "/v1/chat/completions"

    def chat_json(self, system: str, user: str, max_tokens: int = 1200) -> dict | None:
        if not self.available():
            return None
        if self.calls >= self.max_calls:
            return None
        if self.deadline is not None and time.time() > self.deadline:
            return None
        if self.cost_yuan() >= self.budget_yuan:
            return None
        if len(user) > self.max_prompt_chars:
            user = user[: self.max_prompt_chars]
        body = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0.1,
            "max_tokens": max_tokens,
            "reasoning_effort": reasoning_effort_for(self.model),
        }
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        for attempt in range(2):
            self.calls += 1
            try:
                req = urllib.request.Request(self._endpoint(), data=data, headers=headers,
                                             method="POST")
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    payload = json.loads(resp.read().decode("utf-8", "replace"))
                usage = payload.get("usage") or {}
                if usage.get("prompt_tokens"):
                    self.prompt_tokens += int(usage["prompt_tokens"])
                    self.completion_tokens += int(usage.get("completion_tokens") or 0)
                else:
                    # rough fallback: ~3 chars per token
                    self.usage_estimated += 1
                    self.prompt_tokens += max(1, len(user) // 3)
                    self.completion_tokens += max(1, len(str(payload)) // 6)
                content = (payload.get("choices") or [{}])[0].get("message", {}).get("content") or ""
                return _parse_json_object(content)
            except urllib.error.HTTPError as exc:
                self.failures += 1
                if exc.code == 400 and attempt == 0 and body.get("reasoning_effort") != "low":
                    # some gateways reject "none"; retry once with a supported level
                    body["reasoning_effort"] = "low"
                    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
                    continue
                return None
            except Exception:
                self.failures += 1
                if attempt == 0:
                    time.sleep(1.0)
                    continue
                return None
        return None


def _parse_json_object(text: str) -> dict | None:
    if not text:
        return None
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z]*\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        value = json.loads(cleaned[start:end + 1])
    except Exception:
        return None
    return value if isinstance(value, dict) else None
