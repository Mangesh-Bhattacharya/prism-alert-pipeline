from __future__ import annotations

import asyncio
import contextlib
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from ..config import Settings, settings as default_settings
from ..models import NormalizedAlert
from ..pipeline.normalize import normalize
from ..pipeline.runner import Pipeline
from ..sources import scenarios
from ..sources.generator import AlertGenerator
from ..store import Store

# The dashboard ships inside the package so it is present after any install
# (editable, wheel, or Docker), not only when running from a source checkout.
WEB_DIR = Path(__file__).resolve().parents[1] / "web"


def create_app(settings: Settings | None = None) -> FastAPI:
    s = settings or default_settings

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await app.state.pipeline.start()
        if s.generator_enabled:
            app.state.generator.start()
        yield
        app.state.generator.stop()
        await app.state.pipeline.stop()

    app = FastAPI(title="PRISM", version="1.0.0",
                  description="LLM-enriched security alert pipeline",
                  lifespan=lifespan)
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

    from .bus import EventBus
    bus = EventBus()
    store = Store(s.db_path)
    pipeline = Pipeline(s, store, bus.publish)
    generator = AlertGenerator(pipeline, s.ingest_rate_per_s, s.seed)

    app.state.settings = s
    app.state.bus = bus
    app.state.store = store
    app.state.pipeline = pipeline
    app.state.generator = generator

    # ---------------- health & stats ----------------
    @app.get("/api/health")
    async def health() -> dict:
        return {
            "status": "ok",
            "uptime_s": round(time.time() - store.started_at, 1),
            "provider": pipeline.engine.provider.name,
            "model": getattr(pipeline.engine.provider, "model", ""),
            "generator": "running" if (generator._task and not generator._task.done() and not generator.paused) else "stopped",
        }

    @app.get("/api/stats")
    async def stats() -> dict:
        return {
            "pipeline": pipeline.stats(),
            "totals": store.totals(),
            "severity": store.severity_counts(),
            "verdicts": store.verdict_counts(),
            "techniques": [{"id": t, "count": c} for t, c in store.technique_counts(8)],
            "counters": store.counters,
            "subscribers": bus.subscriber_count,
            "generator_emitted": generator.emitted,
            "gate_min_score": s.gate_min_score,
        }

    # ---------------- alerts ----------------
    @app.get("/api/alerts")
    async def list_alerts(
        limit: int = Query(50, ge=1, le=500),
        severity: str | None = None,
        verdict: str | None = None,
        incident_id: str | None = None,
    ) -> dict:
        rows = store.list_alerts(limit, severity, verdict, incident_id)
        return {"count": len(rows), "alerts": [Pipeline._wire_dict(r) for r in rows]}

    @app.get("/api/alerts/{alert_id}")
    async def get_alert(alert_id: str) -> dict:
        row = store.get_alert(alert_id)
        if not row:
            raise HTTPException(404, "alert not found")
        return row

    # ---------------- incidents ----------------
    @app.get("/api/incidents")
    async def incidents(limit: int = Query(25, ge=1, le=200)) -> dict:
        items = [i.model_dump() for i in pipeline.correlator.active(limit)]
        return {"count": len(items), "incidents": items}

    # ---------------- ingest ----------------
    @app.post("/api/ingest")
    async def ingest(request: Request) -> JSONResponse:
        """Accept a raw vendor event, or an already-normalized alert."""
        body = await request.json()
        events = body if isinstance(body, list) else [body]
        if len(events) > 100:
            raise HTTPException(413, "max 100 events per request")
        ids, rejected = [], 0
        for ev in events:
            if not isinstance(ev, dict):
                raise HTTPException(422, "each event must be an object")
            try:
                alert = NormalizedAlert(**ev) if "rule_id" in ev and "source" in ev and "_source" not in ev else normalize(ev)
            except Exception as e:
                raise HTTPException(422, f"could not normalize event: {e}") from e
            ok = await pipeline.submit(alert)
            if ok:
                ids.append(alert.id)
            else:
                rejected += 1
        code = 202 if ids else 429
        return JSONResponse({"accepted": len(ids), "rejected": rejected, "ids": ids}, status_code=code)

    # ---------------- control ----------------
    @app.get("/api/scenarios")
    async def list_scenarios() -> dict:
        return {"scenarios": [{"name": b.__name__, "weight": w} for b, w in scenarios.SCENARIOS]}

    @app.post("/api/scenarios/{name}")
    async def fire_scenario(name: str) -> dict:
        builder = next((b for b, _ in scenarios.SCENARIOS if b.__name__ == name), None)
        if builder is None:
            raise HTTPException(404, f"unknown scenario {name!r}")
        n = await generator.emit_once(builder)
        return {"fired": name, "events": n}

    @app.post("/api/generator/{action}")
    async def generator_control(action: str, rate: float | None = None) -> dict:
        if action == "start":
            generator.paused = False
            generator.start()
        elif action == "stop":
            generator.paused = True
        elif action == "rate":
            if rate is None or not (0.01 <= rate <= 50):
                raise HTTPException(422, "rate must be between 0.01 and 50")
            generator.rate = rate
        else:
            raise HTTPException(404, "action must be start|stop|rate")
        return {"action": action, "rate": generator.rate, "paused": generator.paused}

    # ---------------- websocket ----------------
    @app.websocket("/ws")
    async def ws(socket: WebSocket) -> None:
        await socket.accept()
        q = bus.subscribe()
        try:
            await socket.send_json({"type": "hello", "data": {
                "provider": pipeline.engine.provider.name,
                "model": getattr(pipeline.engine.provider, "model", ""),
                "gate_min_score": s.gate_min_score,
            }})
            # replay recent history so a fresh tab is not an empty screen
            for row in reversed(store.list_alerts(25)):
                await socket.send_json({"type": "alert", "data": Pipeline._wire_dict(row)})

            async def pump() -> None:
                while True:
                    msg = await q.get()
                    await socket.send_text(msg)

            async def heartbeat() -> None:
                while True:
                    await asyncio.sleep(15)
                    await socket.send_json({"type": "stats", "data": {
                        "pipeline": pipeline.stats(), "totals": store.totals()}})

            pump_t = asyncio.create_task(pump())
            hb_t = asyncio.create_task(heartbeat())
            done, pending = await asyncio.wait({pump_t, hb_t}, return_when=asyncio.FIRST_EXCEPTION)
            for t in pending:
                t.cancel()
            for t in done:
                with contextlib.suppress(Exception):
                    t.result()
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            bus.unsubscribe(q)

    # ---------------- static frontend ----------------
    if WEB_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

        @app.get("/")
        async def index() -> FileResponse:
            return FileResponse(str(WEB_DIR / "index.html"))

    return app


app = create_app()
