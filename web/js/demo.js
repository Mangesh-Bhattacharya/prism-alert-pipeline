/* Static demo transport.
 *
 * When no PRISM backend is reachable (GitHub Pages, or ?demo in the URL) the
 * dashboard replays a recording of a real pipeline run made by
 * scripts/record_demo.py. Every alert, verdict, clamp and incident shown was
 * produced by the actual pipeline; only the timestamps are moved to "now".
 *
 * The replay loops. Cumulative counters are carried across loops so the stat
 * tiles keep climbing instead of resetting, and ids are suffixed per loop so
 * the stream never shows two rows with one id.
 */

const ADDITIVE = {
  totals: ['alerts_total', 'gated', 'cached', 'injection_alerts', 'cost_usd'],
  pipeline: ['calls', 'clamps'],
};

const clone = (o) => JSON.parse(JSON.stringify(o));

export class Replay {
  constructor(rec, handlers) {
    this.rec = rec;
    this.h = handlers;
    this.items = [...rec.timeline, ...rec.stats.map((s) => ({ t: s.t, type: 'stats', data: s.data }))]
      .sort((a, b) => a.t - b.t);
    this.duration = Math.max(rec.duration_s || 0, this.items.length ? this.items.at(-1).t + 1 : 1);
    this.final = rec.stats.length ? rec.stats.at(-1).data : null;
    this.loop = 0;
    this.idx = 0;
    this.clock = 0;
    this.paused = false;
    this.burstQueue = [];
    this.burstSeq = 0;
    this.extraInjection = 0;
    this.lastStats = null;
    this.last = performance.now();
  }

  start() {
    this.h.onHello(this.rec.hello);
    // pre-roll a few seconds so a fresh visitor does not land on an empty screen
    this.clock = Math.min(8, this.duration);
    this.drain();
    this.timer = setInterval(() => this.tick(), 100);
  }

  stop() {
    clearInterval(this.timer);
    this.burstQueue = [];
  }

  tick() {
    const now = performance.now();
    const dt = (now - this.last) / 1000;
    this.last = now;
    if (!this.paused) {
      this.clock += dt;
      this.drain();
      if (this.clock >= this.duration) {
        this.loop += 1;
        this.idx = 0;
        this.clock = 0;
      }
    }
    // scenario bursts run on wall-clock time, like a real POST /api/scenarios
    while (this.burstQueue.length && this.burstQueue[0].due <= now) {
      const m = this.burstQueue.shift();
      this.emit(m, m.suffix);
    }
  }

  drain() {
    while (this.idx < this.items.length && this.items[this.idx].t <= this.clock) {
      this.emit(this.items[this.idx], this.loop ? `~${this.loop}` : '');
      this.idx += 1;
    }
  }

  emit(m, suffix) {
    const nowS = Date.now() / 1000;
    if (m.type === 'alert') {
      const a = clone(m.data);
      a.id += suffix;
      if (a.incident_id) a.incident_id += suffix;
      a.ts = nowS;
      if (suffix.startsWith('~b') && (a.injection || []).length) {
        this.extraInjection += 1;
        if (this.lastStats) this.h.onStats(this.withExtras(this.lastStats));
      }
      this.h.onAlert(a);
    } else if (m.type === 'incident') {
      const i = clone(m.data);
      i.id += suffix;
      i.alert_ids = (i.alert_ids || []).map((x) => x + suffix);
      i.updated_at = nowS;
      this.h.onIncident(i);
    } else if (m.type === 'stats') {
      this.lastStats = this.scale(m.data);
      this.h.onStats(this.withExtras(this.lastStats));
    }
  }

  /* add loop * (final totals) to every cumulative counter */
  scale(snapshot) {
    const s = clone(snapshot);
    const k = this.loop;
    const f = this.final;
    if (!k || !f) return s;
    for (const [group, keys] of Object.entries(ADDITIVE)) {
      for (const key of keys) {
        if (s[group] && f[group]) s[group][key] = (s[group][key] || 0) + k * (f[group][key] || 0);
      }
    }
    for (const sev of Object.keys(f.severity || {})) {
      s.severity[sev] = (s.severity[sev] || 0) + k * f.severity[sev];
    }
    const techs = new Map((s.techniques || []).map((t) => [t.id, t.count]));
    for (const t of f.techniques || []) techs.set(t.id, (techs.get(t.id) || 0) + k * t.count);
    s.techniques = [...techs].map(([id, count]) => ({ id, count }))
      .sort((a, b) => b.count - a.count).slice(0, 8);
    return s;
  }

  withExtras(stats) {
    const s = clone(stats);
    if (s.totals) s.totals.injection_alerts = (s.totals.injection_alerts || 0) + this.extraInjection;
    return s;
  }

  fire(name) {
    const burst = (this.rec.bursts || {})[name];
    if (!burst) return;
    this.burstSeq += 1;
    const suffix = `~b${this.burstSeq}`;
    const now = performance.now();
    for (const m of burst) this.burstQueue.push({ ...m, due: now + m.t * 1000, suffix });
    this.burstQueue.sort((a, b) => a.due - b.due);
  }

  togglePause() {
    this.paused = !this.paused;
    return this.paused;
  }
}

export async function loadRecording(url) {
  const r = await fetch(url, { cache: 'no-cache' });
  if (!r.ok) throw new Error(`recording not found (${r.status})`);
  return r.json();
}
