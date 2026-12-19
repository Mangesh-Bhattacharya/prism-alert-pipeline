"""Record a real PRISM run for the static (GitHub Pages) demo.

Boots the actual pipeline, listens on the same WebSocket the dashboard uses,
polls /api/stats, then records the two button scenarios on their own. Output
is a JSON file the dashboard replays when no backend is reachable, so the
public demo shows genuine pipeline decisions rather than hand-written data.

    python scripts/record_demo.py                 # writes web/demo/recording.json
    python scripts/record_demo.py --seconds 120
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import websockets

ROOT = Path(__file__).resolve().parents[1]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def wait_up(base: str) -> None:
    async with httpx.AsyncClient() as c:
        for _ in range(60):
            try:
                if (await c.get(f"{base}/api/health")).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.5)
    raise SystemExit("PRISM did not start")


async def collect(ws, sink: list, t0: float, seconds: float) -> None:
    end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        try:
            raw = await asyncio.wait_for(ws.recv(), timeout=left)
        except asyncio.TimeoutError:
            break
        msg = json.loads(raw)
        if msg.get("type") in ("alert", "incident"):
            sink.append({"t": round(time.monotonic() - t0, 3), **msg})


async def record(base: str, ws_url: str, seconds: float) -> dict:
    async with httpx.AsyncClient(base_url=base, timeout=10) as http, \
            websockets.connect(ws_url, max_size=None) as ws:
        hello = json.loads(await ws.recv())["data"]
        # drop the history replay the server sends to fresh tabs
        await collect(ws, [], time.monotonic(), 1.0)

        timeline: list = []
        stats: list = []
        t0 = time.monotonic()

        async def poll_stats() -> None:
            while True:
                d = (await http.get("/api/stats")).json()
                stats.append({"t": round(time.monotonic() - t0, 3), "data": d})
                await asyncio.sleep(4)

        poller = asyncio.create_task(poll_stats())
        # fire both headline scenarios inside the ambient run as well
        async def fire_later(delay: float, name: str) -> None:
            await asyncio.sleep(delay)
            await http.post(f"/api/scenarios/{name}")

        f1 = asyncio.create_task(fire_later(seconds * 0.3, "prompt_injection_alert"))
        f2 = asyncio.create_task(fire_later(seconds * 0.6, "exfil_chain"))
        await collect(ws, timeline, t0, seconds)
        poller.cancel()
        await asyncio.gather(f1, f2, return_exceptions=True)
        stats.append({"t": round(time.monotonic() - t0, 3), "data": (await http.get("/api/stats")).json()})

        # isolated bursts for the "inject attack" / "exfil chain" buttons
        await http.post("/api/generator/stop")
        await collect(ws, [], time.monotonic(), 3.0)  # drain in-flight work
        bursts: dict = {}
        for name, wait in (("prompt_injection_alert", 4.0), ("exfil_chain", 8.0)):
            sink: list = []
            b0 = time.monotonic()
            await http.post(f"/api/scenarios/{name}")
            await collect(ws, sink, b0, wait)
            bursts[name] = sink

        scenarios = (await http.get("/api/scenarios")).json()["scenarios"]

    return {
        "version": 1,
        "recorded_at": int(time.time()),
        "duration_s": round(seconds, 1),
        "hello": hello,
        "scenarios": scenarios,
        "timeline": timeline,
        "stats": stats,
        "bursts": bursts,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seconds", type=float, default=90)
    ap.add_argument("--rate", type=float, default=1.2)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", default=str(ROOT / "web" / "demo" / "recording.json"))
    args = ap.parse_args()

    port = free_port()
    base = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory() as tmp:
        env = {**os.environ,
               "PRISM_PROVIDER": "heuristic",  # offline; no key, no cost
               "PRISM_PORT": str(port), "PRISM_RATE": str(args.rate),
               "PRISM_SEED": str(args.seed), "PRISM_DB": f"{tmp}/demo.db"}
        proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "prism.api.app:app",
                                 "--port", str(port), "--log-level", "warning"],
                                cwd=ROOT, env=env)
        try:
            asyncio.run(wait_up(base))
            data = asyncio.run(record(base, f"ws://127.0.0.1:{port}/ws", args.seconds))
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, separators=(",", ":"), default=str),
                   encoding="utf-8")
    alerts = sum(1 for m in data["timeline"] if m["type"] == "alert")
    print(f"recorded {alerts} alerts, {len(data['stats'])} stats snapshots, "
          f"bursts: {', '.join(f'{k}={len(v)}' for k, v in data['bursts'].items())} -> {out}")


if __name__ == "__main__":
    main()
