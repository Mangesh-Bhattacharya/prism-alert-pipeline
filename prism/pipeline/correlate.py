"""Group related alerts into incidents.

A single alert is rarely the story. Correlation here is entity-and-time based:
alerts touching the same host, user or external IP inside a window become one
incident, which is what turns the three-stage exfil scenario from three
unremarkable alerts into one obvious one.
"""
from __future__ import annotations

import threading
import time

from ..models import EnrichedAlert, Incident, Severity


MAX_ALERTS_PER_INCIDENT = 12

class Correlator:
    def __init__(self, window_s: int = 900, max_alerts: int = MAX_ALERTS_PER_INCIDENT) -> None:
        self.window_s = window_s
        self.max_alerts = max_alerts
        self.incidents: dict[str, Incident] = {}
        self._by_key: dict[str, str] = {}      # entity key -> incident id
        self._lock = threading.Lock()

    @staticmethod
    def keys_for(ea: EnrichedAlert) -> list[str]:
        """Correlation keys, strongest first.

        External infrastructure (an IP, a domain, a hash) is a far stronger
        signal of a shared campaign than a hostname: a busy server appears in
        unrelated alerts all day, so joining on the host alone collapses a
        whole shift into one meaningless incident.
        """
        a = ea.alert
        strong: list[str] = []
        weak: list[str] = []
        for o in a.observables:
            if o.type == "ip" and not o.internal:
                strong.append(f"ip:{o.value}")
            elif o.type in ("domain", "sha256"):
                strong.append(f"{o.type}:{o.value}")
        if a.user and not a.user.startswith("svc_"):
            weak.append(f"user:{a.user}")
        elif a.user:
            weak.append(f"user:{a.user}")
        if a.asset.hostname:
            weak.append(f"host:{a.asset.hostname}")
        return strong + weak

    @staticmethod
    def _strong_keys(ea: EnrichedAlert) -> set[str]:
        return {k for k in Correlator.keys_for(ea) if k.split(":", 1)[0] in ("ip", "domain", "sha256")}

    def attach(self, ea: EnrichedAlert) -> Incident | None:
        """Attach the alert to a new or existing incident.

        Only alerts the pipeline considers worth tracking create incidents;
        auto-closed noise does not, otherwise every incident would eventually
        absorb every host.
        """
        sev = ea.effective_severity
        if sev.rank < Severity.MEDIUM.rank and not ea.static.bad_observables:
            return None

        now = time.time()
        keys = self.keys_for(ea)
        with self._lock:
            self._expire(now)
            strong = self._strong_keys(ea)
            found: str | None = None
            for k in keys:
                cand = self._by_key.get(k)
                if not cand or cand not in self.incidents:
                    continue
                existing = self.incidents[cand]
                # a full incident stops accreting; the next alert opens a new one
                if len(existing.alert_ids) >= self.max_alerts:
                    continue
                # a weak (host/user) key only joins when the incident is still
                # small or the alert shares external infrastructure with it
                is_strong = k in strong
                if not is_strong and len(existing.alert_ids) >= 4 and not (strong & set(existing.entities)):
                    continue
                found = cand
                break

            if found and found in self.incidents:
                inc = self.incidents[found]
            else:
                inc = Incident(key=keys[0] if keys else f"alert:{ea.alert.id}")
                self.incidents[inc.id] = inc

            if ea.alert.id not in inc.alert_ids:
                inc.alert_ids.append(ea.alert.id)
            inc.updated_at = now
            if sev.rank > inc.severity.rank:
                inc.severity = sev
            if ea.triage:
                for t in ea.triage.attack:
                    if t.id not in inc.techniques:
                        inc.techniques.append(t.id)
            for k in keys:
                # a saturated incident releases its weak keys so later alerts
                # on the same host start a fresh investigation
                if len(inc.alert_ids) >= self.max_alerts and k not in strong:
                    self._by_key.pop(k, None)
                    continue
                self._by_key[k] = inc.id
                if k not in inc.entities:
                    inc.entities.append(k)

            inc.title = self._title(inc, ea)
            ea.incident_id = inc.id
            return inc

    @staticmethod
    def _title(inc: Incident, ea: EnrichedAlert) -> str:
        if len(inc.alert_ids) == 1:
            return ea.alert.rule_name
        host = next((e.split(":", 1)[1] for e in inc.entities if e.startswith("host:")), None)
        ext = next((e.split(":", 1)[1] for e in inc.entities
                    if e.split(":", 1)[0] in ("ip", "domain", "sha256")), None)
        who = ext or host or (inc.entities[0].split(":", 1)[1] if inc.entities else "multiple entities")
        if len(who) > 24:                      # a full hash is unreadable in a title
            who = who[:12] + '\u2026'
        lead = inc.techniques[0] if inc.techniques else None
        n = len(inc.alert_ids)
        return f"{n} correlated alerts on {who}" + (f" · {lead}" if lead else "")

    def _expire(self, now: float) -> None:
        dead = [i for i, inc in self.incidents.items() if now - inc.updated_at > self.window_s]
        for i in dead:
            inc = self.incidents.pop(i)
            inc.status = "closed"
            for k in list(self._by_key):
                if self._by_key[k] == i:
                    del self._by_key[k]

    def active(self, limit: int = 50) -> list[Incident]:
        with self._lock:
            return sorted(self.incidents.values(), key=lambda x: (-x.severity.rank, -x.updated_at))[:limit]
