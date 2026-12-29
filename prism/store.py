"""SQLite persistence and rolling metrics."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from collections import deque

from .models import EnrichedAlert, Incident

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    received_at REAL NOT NULL,
    source TEXT NOT NULL,
    vendor TEXT,
    rule_id TEXT,
    rule_name TEXT,
    hostname TEXT,
    username TEXT,
    raw_severity TEXT,
    effective_severity TEXT,
    risk_score INTEGER,
    verdict TEXT,
    disposition TEXT,
    confidence REAL,
    llm_eligible INTEGER,
    gate_reason TEXT,
    cached INTEGER,
    latency_ms INTEGER,
    cost_usd REAL,
    injection_count INTEGER,
    incident_id TEXT,
    techniques TEXT,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(received_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(effective_severity);
CREATE INDEX IF NOT EXISTS idx_alerts_inc ON alerts(incident_id);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    created_at REAL,
    updated_at REAL,
    title TEXT,
    severity TEXT,
    status TEXT,
    alert_count INTEGER,
    payload TEXT NOT NULL
);
"""


class Store:
    def __init__(self, path: str, max_alerts: int = 0) -> None:
        self.max_alerts = max_alerts          # 0 = keep everything
        self._saves = 0
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(SCHEMA)
        self.conn.commit()
        self._lock = threading.Lock()

        # rolling in-memory metrics for the live dashboard
        self.recent: deque[dict] = deque(maxlen=200)
        self.latencies: deque[int] = deque(maxlen=500)
        self.counters: dict[str, int] = {}
        self.started_at = time.time()

    # ---- writes -----------------------------------------------------
    def save_alert(self, ea: EnrichedAlert) -> None:
        a, t, m = ea.alert, ea.triage, ea.meta
        techs = json.dumps([x.id for x in t.attack]) if t else "[]"
        row = (
            a.id, a.received_at, a.source, a.vendor, a.rule_id, a.rule_name,
            a.asset.hostname, a.user, a.raw_severity.value,
            ea.effective_severity.value, ea.static.risk_score,
            t.verdict.value if t else None,
            t.disposition.value if t else None,
            t.confidence if t else None,
            1 if ea.static.llm_eligible else 0, ea.static.gate_reason,
            1 if (m and m.cached) else 0,
            m.latency_ms if m else 0,
            m.cost_usd if m else 0.0,
            len(ea.injection), ea.incident_id, techs,
            ea.model_dump_json(),
        )
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO alerts VALUES (" + ",".join("?" * 23) + ")", row)
            self._saves += 1
            if self.max_alerts and self._saves % 100 == 0:
                self._prune_locked()
            self.conn.commit()

    def _prune_locked(self) -> None:
        """Retention for long-running public deployments: keep the newest N alerts."""
        self.conn.execute(
            "DELETE FROM alerts WHERE id IN (SELECT id FROM alerts "
            "ORDER BY received_at DESC LIMIT -1 OFFSET ?)", (self.max_alerts,))
        self.conn.execute(
            "DELETE FROM incidents WHERE id NOT IN "
            "(SELECT DISTINCT incident_id FROM alerts WHERE incident_id IS NOT NULL)")

    def save_incident(self, inc: Incident) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO incidents VALUES (?,?,?,?,?,?,?,?)",
                (inc.id, inc.created_at, inc.updated_at, inc.title,
                 inc.severity.value, inc.status, len(inc.alert_ids),
                 inc.model_dump_json()))
            self.conn.commit()

    def bump(self, key: str, n: int = 1) -> None:
        self.counters[key] = self.counters.get(key, 0) + n

    # ---- reads ------------------------------------------------------
    def list_alerts(self, limit: int = 50, severity: str | None = None,
                    verdict: str | None = None, incident_id: str | None = None) -> list[dict]:
        q = "SELECT payload FROM alerts"
        where, args = [], []
        if severity:
            where.append("effective_severity=?")
            args.append(severity)
        if verdict:
            where.append("verdict=?")
            args.append(verdict)
        if incident_id:
            where.append("incident_id=?")
            args.append(incident_id)
        if where:
            q += " WHERE " + " AND ".join(where)
        q += " ORDER BY received_at DESC LIMIT ?"
        args.append(min(limit, 500))
        with self._lock:
            rows = self.conn.execute(q, args).fetchall()
        return [json.loads(r[0]) for r in rows]

    def get_alert(self, alert_id: str) -> dict | None:
        with self._lock:
            r = self.conn.execute("SELECT payload FROM alerts WHERE id=?", (alert_id,)).fetchone()
        return json.loads(r[0]) if r else None

    def severity_counts(self) -> dict[str, int]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT effective_severity, COUNT(*) FROM alerts GROUP BY effective_severity").fetchall()
        return {k: v for k, v in rows}

    def verdict_counts(self) -> dict[str, int]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT COALESCE(verdict,'gated'), COUNT(*) FROM alerts GROUP BY 1").fetchall()
        return {k: v for k, v in rows}

    def technique_counts(self, limit: int = 10) -> list[tuple[str, int]]:
        with self._lock:
            rows = self.conn.execute("SELECT techniques FROM alerts WHERE techniques != '[]'").fetchall()
        tally: dict[str, int] = {}
        for (blob,) in rows:
            for t in json.loads(blob):
                tally[t] = tally.get(t, 0) + 1
        return sorted(tally.items(), key=lambda x: -x[1])[:limit]

    def totals(self) -> dict:
        with self._lock:
            total, gated, cached, inj, cost = self.conn.execute(
                "SELECT COUNT(*), SUM(llm_eligible=0), SUM(cached), "
                "SUM(injection_count>0), COALESCE(SUM(cost_usd),0) FROM alerts").fetchone()
        return {
            "alerts_total": total or 0,
            "gated": gated or 0,
            "cached": cached or 0,
            "injection_alerts": inj or 0,
            "cost_usd": round(cost or 0.0, 6),
        }

    def p95_latency(self) -> int:
        if not self.latencies:
            return 0
        s = sorted(self.latencies)
        return s[min(len(s) - 1, int(len(s) * 0.95))]
