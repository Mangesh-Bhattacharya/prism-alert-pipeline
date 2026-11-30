"""Triage engine: the only component allowed to talk to a model.

Order of operations matters and is enforced here:

    gate -> cache -> model -> parse -> validate -> safety clamp -> record

The safety clamp is the part that makes this usable in a real SOC. A model's
output is a suggestion; it is not permitted to silence an alert that
deterministic evidence says is dangerous, and it is not permitted to be
persuaded by text an attacker wrote.
"""
from __future__ import annotations

import asyncio
import time

from ..config import Settings
from ..models import (
    Disposition, EnrichedAlert, EnrichmentMeta, InjectionFinding,
    NormalizedAlert, Severity, StaticContext, Triage, Verdict,
)
from . import prompts
from .base import LLMError, parse_triage
from .cache import TriageCache
from .providers import build_provider, cost_usd


class BudgetExceeded(LLMError):
    pass


class _Budget:
    """Rolling one-hour spend cap, so a traffic spike cannot run up a bill."""

    def __init__(self, usd_per_hour: float) -> None:
        self.cap = usd_per_hour
        self._events: list[tuple[float, float]] = []

    def spent(self, now: float | None = None) -> float:
        now = now or time.time()
        self._events = [(t, c) for t, c in self._events if now - t < 3600]
        return sum(c for _, c in self._events)

    def allow(self) -> bool:
        return self.cap <= 0 or self.spent() < self.cap

    def record(self, usd: float) -> None:
        self._events.append((time.time(), usd))


class TriageEngine:
    def __init__(self, settings: Settings, cache: TriageCache | None = None) -> None:
        self.s = settings
        self.provider = build_provider(
            settings.provider, settings.model, settings.api_key,
            settings.ollama_host, settings.llm_timeout_s)
        self.cache = cache
        self.budget = _Budget(settings.budget_usd_per_hour)
        self._sem = asyncio.Semaphore(max(1, settings.llm_concurrency))
        self.calls = 0
        self.failures = 0
        self.total_cost = 0.0
        self.clamps = 0

    # ----------------------------------------------------------------
    async def triage(
        self,
        alert: NormalizedAlert,
        ctx: StaticContext,
        findings: list[InjectionFinding],
    ) -> tuple[Triage | None, EnrichmentMeta]:
        model = getattr(self.provider, "model", "")
        meta = EnrichmentMeta(provider=self.provider.name, model=model)

        if not ctx.llm_eligible:
            meta.error = "gated"
            return None, meta

        if self.cache and self.s.cache_enabled:
            hit = self.cache.get(alert.semantic_key(), self.provider.name, model)
            if hit is not None:
                meta.cached = True
                return self._clamp(hit, ctx, findings), meta

        if not self.budget.allow():
            meta.error = f"hourly budget ${self.s.budget_usd_per_hour:.2f} exhausted"
            return None, meta

        system, user, prompt_hash = prompts.build(alert, ctx, findings)
        meta.prompt_hash = prompt_hash

        t0 = time.perf_counter()
        last_err: str | None = None
        attempt_user = user

        async with self._sem:
            for attempt in range(1, max(1, self.s.llm_max_attempts) + 1):
                meta.attempts = attempt
                try:
                    text, pt, ct = await asyncio.wait_for(
                        self.provider.complete(system, attempt_user),
                        timeout=self.s.llm_timeout_s + 5)
                    self.calls += 1
                    meta.prompt_tokens += pt
                    meta.completion_tokens += ct
                    usd = cost_usd(model, pt, ct)
                    meta.cost_usd += usd
                    self.total_cost += usd
                    self.budget.record(usd)

                    triage = parse_triage(text)
                    meta.latency_ms = int((time.perf_counter() - t0) * 1000)
                    meta.repaired = attempt > 1

                    safe = self._clamp(triage, ctx, findings)
                    if self.cache and self.s.cache_enabled:
                        self.cache.put(alert.semantic_key(), self.provider.name, model, safe)
                    return safe, meta

                except asyncio.TimeoutError:
                    last_err = f"timeout after {self.s.llm_timeout_s}s"
                except LLMError as e:
                    last_err = str(e)[:300]
                    # one repair round trip, showing the model its own error
                    attempt_user = user + prompts.REPAIR_SUFFIX.format(error=last_err)
                except Exception as e:  # provider/transport failure
                    last_err = f"{type(e).__name__}: {e}"[:300]

        self.failures += 1
        meta.latency_ms = int((time.perf_counter() - t0) * 1000)
        meta.error = last_err or "unknown failure"
        return None, meta

    # ----------------------------------------------------------------
    def _clamp(self, t: Triage, ctx: StaticContext, findings: list[InjectionFinding]) -> Triage:
        """Bound the model's judgement by deterministic evidence.

        Anything a model says that would reduce attention on an alert is
        checked against facts the model cannot argue with. This is what makes
        prompt injection a non-event rather than a bypass: even if the text
        persuades the model, it cannot persuade this function.
        """
        out = t.model_copy(deep=True)
        notes: list[str] = []

        if findings:
            high = [f for f in findings if f.severity == "high"]
            if out.verdict in (Verdict.FALSE_POSITIVE, Verdict.BENIGN_TRUE_POSITIVE):
                out.verdict = Verdict.NEEDS_REVIEW
                notes.append(
                    "Model returned a benign verdict on an alert whose fields contain "
                    "instructions aimed at automated triage. Verdict forced to needs_review: "
                    "a benign call cannot be accepted from content the adversary controls.")
            if out.disposition == Disposition.AUTO_CLOSE:
                out.disposition = Disposition.INVESTIGATE
                notes.append("Auto-close blocked while injection content is present.")
            if high and out.severity.rank < Severity.HIGH.rank:
                out.severity = Severity.HIGH
                notes.append(
                    f"Severity floored at high: {len(high)} high-confidence injection "
                    "pattern(s) detected, which is itself an indicator of targeted activity.")
            out.confidence = min(out.confidence, 0.6)

        if ctx.bad_observables and out.verdict == Verdict.FALSE_POSITIVE:
            out.verdict = Verdict.NEEDS_REVIEW
            notes.append(
                f"Threat-intel match present ({'; '.join(ctx.bad_observables[:2])}); "
                "a false-positive verdict is not accepted against confirmed known-bad infrastructure.")

        if ctx.risk_score >= 85 and out.severity.rank < Severity.HIGH.rank:
            out.severity = Severity.HIGH
            notes.append(f"Severity floored at high: deterministic risk score {ctx.risk_score}/100.")

        if ctx.risk_score >= 85 and out.disposition == Disposition.AUTO_CLOSE:
            out.disposition = Disposition.ESCALATE
            notes.append("Auto-close blocked on a high deterministic risk score.")

        if notes:
            self.clamps += 1
            out.reasoning = (out.reasoning + "\n\n[PIPELINE SAFETY CLAMP] " + " ".join(notes))[:2000]
        return out

    # ----------------------------------------------------------------
    def stats(self) -> dict:
        return {
            "provider": self.provider.name,
            "model": getattr(self.provider, "model", ""),
            "calls": self.calls,
            "failures": self.failures,
            "clamps": self.clamps,
            "cost_usd": round(self.total_cost, 6),
            "budget_usd_per_hour": self.s.budget_usd_per_hour,
            "budget_spent_1h": round(self.budget.spent(), 6),
            "cache_hits": self.cache.hits if self.cache else 0,
            "cache_misses": self.cache.misses if self.cache else 0,
            "cache_hit_rate": round(self.cache.hit_rate, 3) if self.cache else 0.0,
        }
