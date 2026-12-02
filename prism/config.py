from __future__ import annotations

import os
from dataclasses import dataclass, field


def _b(key: str, default: bool) -> bool:
    v = os.getenv(key)
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


def _i(key: str, default: int) -> int:
    try:
        return int(os.getenv(key, default))
    except (TypeError, ValueError):
        return default


def _f(key: str, default: float) -> float:
    try:
        return float(os.getenv(key, default))
    except (TypeError, ValueError):
        return default


@dataclass
class Settings:
    # --- LLM ---------------------------------------------------------
    provider: str = field(default_factory=lambda: os.getenv("PRISM_PROVIDER", "heuristic"))
    model: str = field(default_factory=lambda: os.getenv("PRISM_MODEL", ""))
    api_key: str = field(default_factory=lambda: os.getenv("PRISM_API_KEY", "") or os.getenv("ANTHROPIC_API_KEY", "") or os.getenv("OPENAI_API_KEY", ""))
    ollama_host: str = field(default_factory=lambda: os.getenv("PRISM_OLLAMA_HOST", "http://127.0.0.1:11434"))
    llm_timeout_s: float = field(default_factory=lambda: _f("PRISM_LLM_TIMEOUT", 30.0))
    llm_max_attempts: int = field(default_factory=lambda: _i("PRISM_LLM_ATTEMPTS", 2))
    llm_concurrency: int = field(default_factory=lambda: _i("PRISM_LLM_CONCURRENCY", 4))

    # --- gating / cost control --------------------------------------
    gate_min_score: int = field(default_factory=lambda: _i("PRISM_GATE_MIN_SCORE", 25))
    cache_enabled: bool = field(default_factory=lambda: _b("PRISM_CACHE", True))
    cache_ttl_s: int = field(default_factory=lambda: _i("PRISM_CACHE_TTL", 86400))
    budget_usd_per_hour: float = field(default_factory=lambda: _f("PRISM_BUDGET_USD_HOUR", 1.0))

    # --- dedup / correlation ----------------------------------------
    suppress_window_s: int = field(default_factory=lambda: _i("PRISM_SUPPRESS_WINDOW", 300))
    correlate_window_s: int = field(default_factory=lambda: _i("PRISM_CORRELATE_WINDOW", 900))

    # --- runtime -----------------------------------------------------
    db_path: str = field(default_factory=lambda: os.getenv("PRISM_DB", "data/prism.db"))
    ingest_rate_per_s: float = field(default_factory=lambda: _f("PRISM_RATE", 0.8))
    generator_enabled: bool = field(default_factory=lambda: _b("PRISM_GENERATOR", True))
    seed: int = field(default_factory=lambda: _i("PRISM_SEED", 0))
    host: str = field(default_factory=lambda: os.getenv("PRISM_HOST", "127.0.0.1"))
    # PORT is what most hosts (Render, Fly, Heroku-style) inject
    port: int = field(default_factory=lambda: _i("PRISM_PORT", _i("PORT", 8000)))

    # --- public deployment -------------------------------------------
    # PRISM_PUBLIC=1 hardens the API for anonymous internet traffic: shared
    # generator controls are disabled, ingest needs a bearer token, scenario
    # firing is rate-limited per client, WebSocket origins and client count
    # are checked, and the alerts table is capped.
    public_mode: bool = field(default_factory=lambda: _b("PRISM_PUBLIC", False))
    cors_origins: list[str] = field(default_factory=lambda: [
        o.strip().rstrip("/") for o in os.getenv("PRISM_CORS_ORIGINS", "*").split(",") if o.strip()])
    ingest_token: str = field(default_factory=lambda: os.getenv("PRISM_INGEST_TOKEN", ""))
    allow_paid_provider: bool = field(default_factory=lambda: _b("PRISM_ALLOW_PAID_PROVIDER", False))
    max_alerts: int = field(default_factory=lambda: _i("PRISM_MAX_ALERTS", 0))   # 0 = unbounded
    max_ws_clients: int = field(default_factory=lambda: _i("PRISM_MAX_WS", 200))
    scenario_cooldown_s: float = field(default_factory=lambda: _f("PRISM_SCENARIO_COOLDOWN", 3.0))


settings = Settings()
