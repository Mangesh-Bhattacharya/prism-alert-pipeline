"""Print what the pipeline decided. Used by scripts/demo.sh."""
from __future__ import annotations

import json
import sys
import urllib.request

base = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"


def get(path: str) -> dict:
    with urllib.request.urlopen(base + path, timeout=10) as r:
        return json.load(r)


alerts = get("/api/alerts?limit=60")["alerts"]

print("\n  injection alerts — note severity, and that none were auto-closed")
shown = 0
for a in alerts:
    if a.get("injection") and shown < 2:
        print(f"    {a['severity']:<9} risk {a['risk_score']:>3}  "
              f"verdict={a['verdict']}  disposition={a['disposition']}  "
              f"findings={len(a['injection'])}")
        shown += 1
if not shown:
    print("    (none in the last 60 alerts)")

print("\n  correlated incidents")
for i in get("/api/incidents")["incidents"][:5]:
    print(f"    {i['severity']:<9} {len(i['alert_ids']):>2} alerts  {i['title']}")

d = get("/api/stats")
p, t = d["pipeline"], d["totals"]
total, calls = t["alerts_total"], p["calls"]
pct = round((total - calls) / total * 100) if total else 0
print("\n  cost control")
print(f"    {total} alerts -> {calls} model calls ({pct}% avoided), "
      f"cache hit rate {p['cache_hit_rate']:.0%}, p95 {p['p95_latency_ms']}ms")
print(f"    clamps applied: {p['clamps']}   injection alerts: {t['injection_alerts']}")
