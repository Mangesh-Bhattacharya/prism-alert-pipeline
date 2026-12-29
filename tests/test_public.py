"""Hardening for a public, anonymous deployment (PRISM_PUBLIC=1)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from prism.api.app import create_app
from prism.config import Settings

PAGES = "https://mangesh-bhattacharya.github.io"


def make(**kw) -> TestClient:
    base = dict(provider="heuristic", db_path=":memory:", generator_enabled=False, seed=1,
                public_mode=True, cors_origins=[PAGES], ingest_token="s3cret",
                scenario_cooldown_s=60)
    base.update(kw)
    return TestClient(create_app(Settings(**base)))


@pytest.fixture
def public():
    with make() as c:
        yield c


EVENT = {"_source": "edr", "detection_id": "E1", "title": "t", "severity": "high"}


def test_health_reports_public(public):
    assert public.get("/api/health").json()["public"] is True


def test_ingest_requires_token(public):
    assert public.post("/api/ingest", json=EVENT).status_code == 401
    assert public.post("/api/ingest", json=EVENT,
                       headers={"Authorization": "Bearer wrong"}).status_code == 401
    r = public.post("/api/ingest", json=EVENT, headers={"Authorization": "Bearer s3cret"})
    assert r.status_code == 202


def test_ingest_disabled_without_configured_token():
    with make(ingest_token="") as c:
        assert c.post("/api/ingest", json=EVENT,
                      headers={"Authorization": "Bearer "}).status_code == 403


def test_generator_control_disabled(public):
    for action in ("stop", "start", "rate"):
        assert public.post(f"/api/generator/{action}").status_code == 403


def test_scenarios_rate_limited_per_client(public):
    assert public.post("/api/scenarios/failed_logins").status_code == 200
    assert public.post("/api/scenarios/failed_logins").status_code == 429
    # a different client (as seen through the proxy) is not affected
    r = public.post("/api/scenarios/failed_logins", headers={"X-Forwarded-For": "203.0.113.9"})
    assert r.status_code == 200


def test_forwarded_for_uses_proxy_appended_entry(public):
    # a client cannot dodge the limit by prepending its own X-Forwarded-For value
    h1 = {"X-Forwarded-For": "1.1.1.1, 198.51.100.7"}
    h2 = {"X-Forwarded-For": "2.2.2.2, 198.51.100.7"}
    assert public.post("/api/scenarios/failed_logins", headers=h1).status_code == 200
    assert public.post("/api/scenarios/failed_logins", headers=h2).status_code == 429


def test_cors_allows_pages_origin_only(public):
    ok = public.get("/api/health", headers={"Origin": PAGES})
    assert ok.headers.get("access-control-allow-origin") == PAGES
    bad = public.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in bad.headers


def test_websocket_origin_checked(public):
    with public.websocket_connect("/ws", headers={"Origin": PAGES}) as ws:
        assert ws.receive_json()["type"] == "hello"
    with pytest.raises(WebSocketDisconnect):
        with public.websocket_connect("/ws", headers={"Origin": "https://evil.example"}) as ws:
            ws.receive_json()


def test_websocket_client_cap():
    with make(max_ws_clients=0) as c:
        with pytest.raises(WebSocketDisconnect):
            with c.websocket_connect("/ws", headers={"Origin": PAGES}) as ws:
                ws.receive_json()


def test_security_headers(public):
    h = public.get("/api/health").headers
    assert h["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in h["content-security-policy"]


def test_paid_provider_refused_in_public_mode():
    with pytest.raises(RuntimeError):
        create_app(Settings(provider="anthropic", db_path=":memory:",
                            generator_enabled=False, public_mode=True))


def test_retention_caps_alert_table(tmp_path):
    from prism.store import Store
    st = Store(str(tmp_path / "t.db"), max_alerts=50)
    for i in range(400):
        st.conn.execute("INSERT INTO alerts (id, received_at, source, payload) VALUES (?,?,?,?)",
                        (f"a{i}", float(i), "edr", "{}"))
        st._saves += 1
        if st._saves % 100 == 0:
            st._prune_locked()
    n = st.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    newest = st.conn.execute("SELECT MAX(received_at) FROM alerts").fetchone()[0]
    assert n == 50 and newest == 399.0
