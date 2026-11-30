"""Semantic triage cache.

SOC queues are extraordinarily repetitive: the same rule fires on the same
shape of event all day. Caching on the alert's semantic key instead of its
exact text means the second host hit by one campaign is answered for free,
which is the difference between an affordable pipeline and an unaffordable one.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time

from ..models import Triage


class TriageCache:
    def __init__(self, conn: sqlite3.Connection, ttl_s: int = 86400) -> None:
        self.conn, self.ttl_s = conn, ttl_s
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0
        with self._lock:
            self.conn.execute("""
                CREATE TABLE IF NOT EXISTS triage_cache (
                    key TEXT PRIMARY KEY,
                    provider TEXT NOT NULL,
                    model TEXT NOT NULL,
                    triage TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    hit_count INTEGER NOT NULL DEFAULT 0
                )""")
            self.conn.commit()

    def _k(self, key: str, provider: str, model: str) -> str:
        return f"{provider}:{model}:{key}"

    def get(self, key: str, provider: str, model: str) -> Triage | None:
        k = self._k(key, provider, model)
        with self._lock:
            row = self.conn.execute(
                "SELECT triage, created_at FROM triage_cache WHERE key=?", (k,)).fetchone()
            if not row:
                self.misses += 1
                return None
            if time.time() - row[1] > self.ttl_s:
                self.conn.execute("DELETE FROM triage_cache WHERE key=?", (k,))
                self.conn.commit()
                self.misses += 1
                return None
            self.conn.execute("UPDATE triage_cache SET hit_count=hit_count+1 WHERE key=?", (k,))
            self.conn.commit()
            self.hits += 1
            try:
                return Triage(**json.loads(row[0]))
            except Exception:
                return None

    def put(self, key: str, provider: str, model: str, triage: Triage) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO triage_cache(key,provider,model,triage,created_at,hit_count)"
                " VALUES(?,?,?,?,?,COALESCE((SELECT hit_count FROM triage_cache WHERE key=?),0))",
                (self._k(key, provider, model), provider, model,
                 triage.model_dump_json(), time.time(), self._k(key, provider, model)))
            self.conn.commit()

    @property
    def hit_rate(self) -> float:
        total = self.hits + self.misses
        return (self.hits / total) if total else 0.0
