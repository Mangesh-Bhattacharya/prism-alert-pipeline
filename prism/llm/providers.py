"""Live LLM providers. Each returns (text, prompt_tokens, completion_tokens).

Kept thin on purpose: all parsing, validation, caching, gating and retry live
in the engine, so adding a provider never changes pipeline behaviour.
"""
from __future__ import annotations

import json
import os

import httpx

from .base import LLMError

# published list prices per million tokens, for the cost meter on the dashboard
PRICES: dict[str, tuple[float, float]] = {
    "claude-opus-4-5": (5.00, 25.00),
    "claude-sonnet-4-5": (3.00, 15.00),
    "claude-haiku-4-5": (1.00, 5.00),
    "gpt-4o": (2.50, 10.00),
    "gpt-4o-mini": (0.15, 0.60),
}


def price_for(model: str) -> tuple[float, float]:
    for key, p in PRICES.items():
        if model.startswith(key):
            return p
    return (0.0, 0.0)


def cost_usd(model: str, pt: int, ct: int) -> float:
    pin, pout = price_for(model)
    return (pt / 1_000_000) * pin + (ct / 1_000_000) * pout


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, api_key: str, model: str = "claude-haiku-4-5", timeout: float = 30.0) -> None:
        if not api_key:
            raise LLMError("anthropic provider requires PRISM_API_KEY or ANTHROPIC_API_KEY")
        self.api_key, self.model, self.timeout = api_key, model, timeout

    async def complete(self, system: str, user: str) -> tuple[str, int, int]:
        payload = {
            "model": self.model,
            "max_tokens": 1024,
            "temperature": 0,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        async with httpx.AsyncClient(timeout=self.timeout) as c:
            r = await c.post(
                "https://api.anthropic.com/v1/messages",
                headers={"x-api-key": self.api_key, "anthropic-version": "2023-06-01",
                         "content-type": "application/json"},
                json=payload,
            )
        if r.status_code != 200:
            raise LLMError(f"anthropic {r.status_code}: {r.text[:200]}")
        d = r.json()
        text = "".join(b.get("text", "") for b in d.get("content", []) if b.get("type") == "text")
        u = d.get("usage", {})
        return text, u.get("input_tokens", 0), u.get("output_tokens", 0)


class OpenAIProvider:
    name = "openai"

    def __init__(self, api_key: str, model: str = "gpt-4o-mini", timeout: float = 30.0) -> None:
        if not api_key:
            raise LLMError("openai provider requires PRISM_API_KEY or OPENAI_API_KEY")
        self.api_key, self.model, self.timeout = api_key, model, timeout

    async def complete(self, system: str, user: str) -> tuple[str, int, int]:
        payload = {
            "model": self.model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        async with httpx.AsyncClient(timeout=self.timeout) as c:
            r = await c.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {self.api_key}", "content-type": "application/json"},
                json=payload,
            )
        if r.status_code != 200:
            raise LLMError(f"openai {r.status_code}: {r.text[:200]}")
        d = r.json()
        text = d["choices"][0]["message"]["content"]
        u = d.get("usage", {})
        return text, u.get("prompt_tokens", 0), u.get("completion_tokens", 0)


class OllamaProvider:
    """Local models. Useful when alert content cannot leave the network."""
    name = "ollama"

    def __init__(self, host: str = "http://127.0.0.1:11434", model: str = "llama3.1:8b", timeout: float = 60.0) -> None:
        self.host, self.model, self.timeout = host.rstrip("/"), model, timeout

    async def complete(self, system: str, user: str) -> tuple[str, int, int]:
        payload = {
            "model": self.model, "stream": False, "format": "json",
            "options": {"temperature": 0},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        async with httpx.AsyncClient(timeout=self.timeout) as c:
            r = await c.post(f"{self.host}/api/chat", json=payload)
        if r.status_code != 200:
            raise LLMError(f"ollama {r.status_code}: {r.text[:200]}")
        d = r.json()
        return d.get("message", {}).get("content", ""), d.get("prompt_eval_count", 0), d.get("eval_count", 0)


DEFAULT_MODELS = {
    "anthropic": "claude-haiku-4-5",
    "openai": "gpt-4o-mini",
    "ollama": "llama3.1:8b",
    "heuristic": "rules-v1",
}


def build_provider(provider: str, model: str, api_key: str, ollama_host: str, timeout: float):
    from .heuristic import HeuristicProvider

    provider = (provider or "heuristic").lower()
    model = model or DEFAULT_MODELS.get(provider, "")
    if provider in ("heuristic", "mock", "offline", "none"):
        return HeuristicProvider()
    if provider == "anthropic":
        return AnthropicProvider(api_key, model, timeout)
    if provider == "openai":
        return OpenAIProvider(api_key, model, timeout)
    if provider == "ollama":
        return OllamaProvider(ollama_host, model, timeout)
    raise LLMError(f"unknown provider {provider!r}; use heuristic|anthropic|openai|ollama")
