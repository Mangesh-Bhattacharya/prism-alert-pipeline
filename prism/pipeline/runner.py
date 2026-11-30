"""Pipeline runner.

An asyncio queue between ingest and enrichment, with a fixed pool of workers.
Ingest never blocks on model latency, and the queue depth is published to the
dashboard so back-pressure is visible rather than silent.
"""
from __future__ import annotations

import asyncio
import contextlib
import time

from ..config import Settings
from ..llm.cache import TriageCache
from ..llm.engine import TriageEngine
from ..models import EnrichedAlert, NormalizedAlert, Stage
from ..store import Store
from . import guard, score
from .correlate import Correlator
from .dedup import Deduper


class Pipeline:
    def __init__(self, settings: Settings, store: Store, publish) -> None:
        self.s = settings
        self.store = store
        self.publish = publish                      # (event_type, data) -> None
        self.cache = TriageCache(store.conn, settings.cache_ttl_s)
        self.engine = TriageEngine(settings, self.cache)
        self.deduper = Deduper(settings.suppress_window_s)
        self.correlator = Correlator(settings.correlate_window_s)
        self.queue: asyncio.Queue[NormalizedAlert] = asyncio.Queue(maxsize=1000)
        self._workers: list[asyncio.Task] = []
        self._running = False
        self.ingested = 0
        self.processed = 0
        self.rejected = 0
        # fingerprint -> triage of the first occurrence, so a suppressed
        # duplicate still carries a verdict instead of showing up blank
        self._inherited: dict[str, object] = {}

    # ---- lifecycle --------------------------------------------------
    async def start(self, workers: int | None = None) -> None:
        if self._running:
            return
        self._running = True
        n = workers or max(2, self.s.llm_concurrency)
        self._workers = [asyncio.create_task(self._worker(i)) for i in range(n)]

    async def stop(self) -> None:
        self._running = False
        for t in self._workers:
            t.cancel()
        for t in self._workers:
            with contextlib.suppress(asyncio.CancelledError):
                await t
        self._workers.clear()

    # ---- ingest -----------------------------------------------------
    async def submit(self, alert: NormalizedAlert) -> bool:
        """Non-blocking ingest. Returns False if the queue is saturated."""
        try:
            self.queue.put_nowait(alert)
        except asyncio.QueueFull:
            self.rejected += 1
            self.store.bump("rejected_backpressure")
            return False
        self.ingested += 1
        self.publish("ingest", {
            "id": alert.id, "rule_name": alert.rule_name, "source": alert.source,
            "severity": alert.raw_severity.value, "ts": alert.received_at,
            "queue_depth": self.queue.qsize(),
        })
        return True

    # ---- workers ----------------------------------------------------
    async def _worker(self, idx: int) -> None:
        while self._running:
            try:
                alert = await self.queue.get()
            except asyncio.CancelledError:
                return
            try:
                ea = await self.process(alert)
                self.publish("alert", self._wire(ea))
            except Exception as e:  # a single bad alert must not kill a worker
                self.store.bump("worker_errors")
                self.publish("error", {"alert_id": alert.id, "error": f"{type(e).__name__}: {e}"[:200]})
            finally:
                self.queue.task_done()

    # ---- the pipeline itself ----------------------------------------
    async def process(self, alert: NormalizedAlert) -> EnrichedAlert:
        t0 = time.perf_counter()

        findings = guard.scan(alert.untrusted)
        inj_weight = guard.risk_weight(findings)

        count, first_seen = self.deduper.observe(alert.fingerprint())

        ctx = score.score(alert, count, inj_weight)
        ctx.first_seen = first_seen
        ctx = score.gate(ctx, alert, self.s.gate_min_score)

        ea = EnrichedAlert(alert=alert, static=ctx, injection=findings,
                           stage=Stage.ENRICHED_STATIC)

        fp = alert.fingerprint()
        if count > 1 and fp in self._inherited:
            # suppressed duplicate: reuse the first occurrence's judgement
            triage, meta = self._inherited[fp]
            triage = triage.model_copy(deep=True)
            meta = meta.model_copy(deep=True)
            meta.cached = True
            meta.latency_ms = 0
            meta.cost_usd = 0.0
            ctx.gate_reason = (f"suppressed duplicate ({count} in window); "
                               "triage inherited from first occurrence")
            ea.stage = Stage.SUPPRESSED
        else:
            triage, meta = await self.engine.triage(alert, ctx, findings)
            if triage is not None:
                ea.stage = Stage.ENRICHED_LLM
                self._inherited[fp] = (triage, meta)
            elif not ctx.llm_eligible:
                ea.stage = Stage.SUPPRESSED if count > 1 else Stage.DEDUPED
            else:
                ea.stage = Stage.FAILED
        ea.triage, ea.meta = triage, meta

        inc = self.correlator.attach(ea)
        if inc:
            ea.stage = Stage.CORRELATED
            self.store.save_incident(inc)
            self.publish("incident", inc.model_dump())

        ea.stage = Stage.PUBLISHED
        ea.published_at = time.time()

        total_ms = int((time.perf_counter() - t0) * 1000)
        self.store.latencies.append(total_ms)
        self.store.save_alert(ea)
        self.store.bump(f"stage_{ea.stage.value}")
        self.store.bump(f"severity_{ea.effective_severity.value}")
        if findings:
            self.store.bump("injection_detected")
        self.processed += 1
        return ea

    # ---- wire format ------------------------------------------------
    @staticmethod
    def _wire(ea: EnrichedAlert) -> dict:
        a, t, m = ea.alert, ea.triage, ea.meta
        return {
            "id": a.id,
            "ts": ea.published_at,
            "source": a.source,
            "vendor": a.vendor,
            "rule_name": a.rule_name,
            "rule_id": a.rule_id,
            "hostname": a.asset.hostname,
            "criticality": a.asset.criticality,
            "user": a.user,
            "raw_severity": a.raw_severity.value,
            "severity": ea.effective_severity.value,
            "risk_score": ea.static.risk_score,
            "score_factors": ea.static.score_factors,
            "duplicate_count": ea.static.duplicate_count,
            "bad_observables": ea.static.bad_observables,
            "gate_reason": ea.static.gate_reason,
            "llm_eligible": ea.static.llm_eligible,
            "verdict": t.verdict.value if t else None,
            "disposition": t.disposition.value if t else None,
            "confidence": t.confidence if t else None,
            "summary": t.summary if t else None,
            "reasoning": t.reasoning if t else None,
            "attack": [x.model_dump() for x in t.attack] if t else [],
            "next_steps": t.next_steps if t else [],
            "questions": t.questions if t else [],
            "abstained": t.abstained if t else False,
            "injection": [f.model_dump() for f in ea.injection],
            "incident_id": ea.incident_id,
            "meta": m.model_dump() if m else None,
            "observables": [o.model_dump() for o in a.observables],
        }

    @staticmethod
    def _wire_dict(row: dict) -> dict:
        """Same wire format as _wire, rebuilt from a stored EnrichedAlert dict."""
        a = row.get("alert", {})
        st = row.get("static", {})
        t = row.get("triage") or {}
        asset = a.get("asset", {})
        sev = t.get("severity") or a.get("raw_severity")
        if (st.get("risk_score") or 0) >= 85:
            order = ["info", "low", "medium", "high", "critical"]
            if order.index(sev) < order.index("high"):
                sev = "high"
        return {
            "id": a.get("id"),
            "ts": row.get("published_at") or a.get("received_at"),
            "source": a.get("source"),
            "vendor": a.get("vendor"),
            "rule_name": a.get("rule_name"),
            "rule_id": a.get("rule_id"),
            "hostname": asset.get("hostname"),
            "criticality": asset.get("criticality"),
            "user": a.get("user"),
            "raw_severity": a.get("raw_severity"),
            "severity": sev,
            "risk_score": st.get("risk_score", 0),
            "score_factors": st.get("score_factors", []),
            "duplicate_count": st.get("duplicate_count", 1),
            "bad_observables": st.get("bad_observables", []),
            "gate_reason": st.get("gate_reason", ""),
            "llm_eligible": st.get("llm_eligible", True),
            "verdict": t.get("verdict"),
            "disposition": t.get("disposition"),
            "confidence": t.get("confidence"),
            "summary": t.get("summary"),
            "reasoning": t.get("reasoning"),
            "attack": t.get("attack", []),
            "next_steps": t.get("next_steps", []),
            "questions": t.get("questions", []),
            "abstained": t.get("abstained", False),
            "injection": row.get("injection", []),
            "incident_id": row.get("incident_id"),
            "meta": row.get("meta"),
            "observables": a.get("observables", []),
        }

    def stats(self) -> dict:
        return {
            "ingested": self.ingested,
            "processed": self.processed,
            "rejected": self.rejected,
            "queue_depth": self.queue.qsize(),
            "workers": len(self._workers),
            "p95_latency_ms": self.store.p95_latency(),
            "incidents_active": len(self.correlator.incidents),
            **self.engine.stats(),
        }
