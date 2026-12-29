from __future__ import annotations

import asyncio
import contextlib
import hmac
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

WEB_DIR = Path(__file__).resolve().parents[2] / "web"

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    # the dashboard renders inline style attributes; scripts are same-origin only
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'none'"),
}


def client_ip(request_or_socket) -> str:
    """Client address for rate limiting.

    Behind a reverse proxy the peer is the proxy, so take the right-most
    X-Forwarded-For entry: that is the one the proxy itself appended, and
    unlike the left-most entry it cannot be forged by the client.
    """
    xff = request_or_socket.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[-1].strip()
    c = request_or_socket.client
    return c.host if c else "unknown"


class Cooldown:
    """Per-key minimum interval. Small, in-memory, good enough for one instance."""

    def __init__(self, seconds: float, max_keys: int = 10000) -> None:
        self.seconds, self.max_keys = seconds, max_keys
        self._last: dict[str, float] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        if len(self._last) > self.max_keys:
            cut = now - self.seconds
            self._last = {k: v for k, v in self._last.items() if v > cut}
        if now - self._last.get(key, 0.0) < self.seconds:
            return False
        self._last[key] = now
        return True


def create_app(settings: Settings | None = None) -> FastAPI:
    s = settings or default_settings

    if s.public_mode and s.provider != "heuristic" and not s.allow_paid_provider:
        # anonymous visitors can fire scenarios; with a paid model that is
        # someone else spending your API budget
        raise RuntimeError(
            "PRISM_PUBLIC=1 with a paid LLM provider: anonymous traffic would spend your API "
            "budget. Use PRISM_PROVIDER=heuristic, or set PRISM_ALLOW_PAID_PROVIDER=1 deliberately.")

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
    app.add_middleware(
        CORSMiddleware,
        allow_origins=s.cors_origins or ["*"],
        allow_methods=["GET", "POST"],
        allow_headers=["authorization", "content-type"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    scenario_limiter = Cooldown(s.scenario_cooldown_s)

    def origin_allowed(origin: str | None, host: str | None) -> bool:
        if "*" in s.cors_origins or not origin:
            return True                       # non-browser clients send no Origin
        origin = origin.rstrip("/")
        if host and origin.split("://", 1)[-1] == host:
            return True                       # same-origin dashboard
        return origin in s.cors_origins

    from .bus import EventBus
    bus = EventBus()
    store = Store(s.db_path, max_alerts=s.max_alerts)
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
            "public": s.public_mode,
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
        if s.public_mode:
            if not s.ingest_token:
                raise HTTPException(403, "ingest is disabled on this public deployment")
            supplied = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
            if not hmac.compare_digest(supplied.encode(), s.ingest_token.encode()):
                raise HTTPException(401, "missing or invalid bearer token",
                                    headers={"WWW-Authenticate": "Bearer"})
        if int(request.headers.get("content-length") or 0) > 1_000_000:
            raise HTTPException(413, "request body over 1 MB")
        try:
            body = await request.json()
        except Exception as e:
            raise HTTPException(422, "body must be JSON") from e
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
    async def fire_scenario(name: str, request: Request) -> dict:
        builder = next((b for b, _ in scenarios.SCENARIOS if b.__name__ == name), None)
        if builder is None:
            raise HTTPException(404, f"unknown scenario {name!r}")
        if s.public_mode and not scenario_limiter.allow(client_ip(request)):
            raise HTTPException(429, f"one scenario per {s.scenario_cooldown_s:g}s, please",
                                headers={"Retry-After": str(int(s.scenario_cooldown_s) or 1)})
        n = await generator.emit_once(builder)
        return {"fired": name, "events": n}

    @app.post("/api/generator/{action}")
    async def generator_control(action: str, rate: float | None = None) -> dict:
        if s.public_mode:
            # the feed is shared by every visitor; one person must not pause it for all
            raise HTTPException(403, "generator control is disabled on the public deployment; "
                                     "the dashboard's pause button pauses your view only")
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
        if not origin_allowed(socket.headers.get("origin"), socket.headers.get("host")):
            await socket.close(code=1008)    # policy violation: foreign site
            return
        if bus.subscriber_count >= s.max_ws_clients:
            await socket.close(code=1013)    # try again later
            return
        await socket.accept()
        q = bus.subscribe()
        try:
            await socket.send_json({"type": "hello", "data": {
                "provider": pipeline.engine.provider.name,
                "model": getattr(pipeline.engine.provider, "model", ""),
                "gate_min_score": s.gate_min_score,
                "public": s.public_mode,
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
