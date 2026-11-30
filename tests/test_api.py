from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from prism.api.app import create_app
from prism.config import Settings


@pytest.fixture
def client():
    s = Settings(provider="heuristic", db_path=":memory:", generator_enabled=False, seed=1)
    with TestClient(create_app(s)) as c:
        yield c


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_dashboard_and_assets_served(client):
    assert client.get("/").status_code == 200
    for p in ("/static/css/app.css", "/static/js/app.js", "/static/js/flow.js"):
        assert client.get(p).status_code == 200, p


def test_ingest_raw_vendor_event(client):
    r = client.post("/api/ingest", json={
        "_source": "edr", "_vendor": "Defender", "detection_id": "EDR-1",
        "title": "Test detection", "severity": "high",
        "device_name": "SRV-DB-PROD-02", "account": "a.okafor",
    })
    assert r.status_code == 202 and r.json()["accepted"] == 1


def test_ingest_batch(client):
    r = client.post("/api/ingest", json=[
        {"_source": "ids", "signature_id": "1", "signature": "s", "severity": "low"},
        {"_source": "waf", "detection_id": "2", "title": "t", "severity": "medium"},
    ])
    assert r.status_code == 202 and r.json()["accepted"] == 2


def test_ingest_rejects_bad_payload(client):
    assert client.post("/api/ingest", json=["not-an-object"]).status_code == 422
    assert client.post("/api/ingest", json=[{} for _ in range(101)]).status_code == 413


def test_alerts_and_detail_roundtrip(client):
    client.post("/api/ingest", json={
        "_source": "edr", "detection_id": "EDR-2211", "title": "LSASS memory access by unsigned binary",
        "severity": "high", "device_name": "SRV-DB-PROD-02", "account": "a.okafor",
        "process_name": "rundll32.exe", "parent_process": "cmd.exe", "signed": False,
        "sha256": "9f2b7c4a1d8e3f60b5c7a92d4e81f3c06a7b9d2e5f81c3a406b7d9e2f5a8c1b3",
    })
    import time
    for _ in range(50):
        rows = client.get("/api/alerts?limit=5").json()["alerts"]
        if rows:
            break
        time.sleep(0.1)
    assert rows, "alert did not reach the store"
    a = rows[0]
    for k in ("id", "severity", "risk_score", "gate_reason"):
        assert k in a
    assert client.get(f"/api/alerts/{a['id']}").status_code == 200
    assert client.get("/api/alerts/nope").status_code == 404


def test_stats_shape(client):
    d = client.get("/api/stats").json()
    for k in ("pipeline", "totals", "severity", "verdicts", "techniques"):
        assert k in d


def test_scenarios(client):
    names = [s["name"] for s in client.get("/api/scenarios").json()["scenarios"]]
    assert "prompt_injection_alert" in names
    assert client.post("/api/scenarios/prompt_injection_alert").status_code == 200
    assert client.post("/api/scenarios/does_not_exist").status_code == 404


def test_generator_control(client):
    assert client.post("/api/generator/stop").json()["paused"] is True
    assert client.post("/api/generator/start").json()["paused"] is False
    assert client.post("/api/generator/rate?rate=2.5").json()["rate"] == 2.5
    assert client.post("/api/generator/rate?rate=999").status_code == 422
    assert client.post("/api/generator/bogus").status_code == 404


def test_websocket_streams_alerts(client):
    with client.websocket_connect("/ws") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "hello" and "provider" in hello["data"]
        client.post("/api/scenarios/credential_dumping")
        for _ in range(40):
            msg = ws.receive_json()
            if msg["type"] == "alert":
                for k in ("id", "severity", "risk_score", "rule_name"):
                    assert k in msg["data"]
                return
        pytest.fail("no alert received over the websocket")


def test_incidents_endpoint(client):
    client.post("/api/scenarios/exfil_chain")
    import time
    for _ in range(50):
        d = client.get("/api/incidents").json()
        if d["count"]:
            assert "alert_ids" in d["incidents"][0]
            return
        time.sleep(0.1)
    pytest.fail("no incident created from the exfil chain")
