import { FlowCanvas } from './flow.js';
import { Replay, loadRecording } from './demo.js';

// Relative paths so the same page works behind FastAPI and on GitHub Pages.
const DEMO_RECORDING = 'static/demo/recording.json';

// Where the backend lives. Empty = same origin (prism serve). On GitHub Pages
// the deploy workflow writes the hosted backend's URL into this meta tag.
const API_BASE = (() => {
  const v = (document.querySelector('meta[name="prism-api"]')?.content || '').trim();
  return v ? v.replace(/\/?$/, '/') : '';
})();
const REMOTE = API_BASE !== '';
const api = (path) => (REMOTE ? new URL(path, API_BASE).href : path);
const WAKE_TIMEOUT_MS = 150000;   // free-tier hosts sleep; a cold start can take a minute or more

const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_COLOR = {
  info: 'var(--sev-info)', low: 'var(--sev-low)', medium: 'var(--sev-medium)',
  high: 'var(--sev-high)', critical: 'var(--sev-critical)',
};
const TACTIC_SHORT = {
  'Credential Access': 'Cred Access', 'Defense Evasion': 'Def Evasion',
  'Command and Control': 'C2', 'Initial Access': 'Initial Access',
};

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => (
  { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const state = {
  alerts: [],
  incidents: [],
  stats: null,
  filter: 'all',
  selected: null,
  connected: false,
  minuteWindow: [],
  localPause: false,   // public backend: pause this viewer's stream only
  publicBackend: false,
};

let flow;
let replay = null; // set when running the static demo

/* ------------------------------------------------------------------ init */
async function init() {
  flow = new FlowCanvas($('#flowCanvas'));
  bindUI();
  setInterval(renderRate, 1000);

  const forced = new URLSearchParams(location.search).has('demo');
  if (!forced && await backendUp()) {
    startLive();
    return;
  }
  await startDemo();
  if (!forced && REMOTE) wakeBackend();
}

let liveStarted = false;
function startLive() {
  if (liveStarted) return;
  liveStarted = true;
  connect();
  loadScenarios();
  setInterval(refreshStats, 4000);
  refreshStats();
}

/* The hosted backend sleeps when idle. Play the recording while it boots,
   then hand over to the real stream as soon as it answers. */
async function wakeBackend() {
  setModeChip('waking', 'starting backend…',
    `Replaying a recording while the live backend at ${API_BASE} starts up (free hosting sleeps when idle).`);
  const t0 = Date.now();
  while (Date.now() - t0 < WAKE_TIMEOUT_MS) {
    if (await backendUp(8000)) { switchToLive(); return; }
    await new Promise((r) => setTimeout(r, 4000));
  }
  setModeChip('demo', 'recorded run',
    'The live backend did not answer, so this is a replay of a recorded run. Reload to try again.');
}

function switchToLive() {
  if (replay) { replay.stop(); replay = null; }
  state.alerts = [];
  state.incidents = [];
  state.minuteWindow = [];
  renderStream();
  renderIncidents();
  startLive();
}

function setModeChip(kind, label, title) {
  const chip = $('#modeChip');
  chip.hidden = false;
  chip.className = `chip ${kind}`;
  chip.innerHTML = `${kind === 'live' ? 'live' : 'demo'} <b>${esc(label)}</b>`;
  chip.title = title;
}

/* A backend is "up" if /api/health answers. ?demo forces the replay. */
async function backendUp(timeoutMs = 2500) {
  try {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    const r = await fetch(api('api/health'), { cache: 'no-store', signal: ctl.signal });
    clearTimeout(timer);
    if (!r.ok) return false;
    const d = await r.json();
    return d && d.status === 'ok';
  } catch (e) {
    return false;
  }
}

async function startDemo() {
  setModeChip('demo', 'recorded run',
    'No backend is reachable, so this replays a recording of a real PRISM run (scripts/record_demo.py).');
  try {
    const rec = await loadRecording(DEMO_RECORDING);
    replay = new Replay(rec, {
      onHello: (h) => {
        $('#providerChip').innerHTML = `provider <b>${esc(h.provider)}</b> · ${esc(h.model)}`;
        $('#gateChip').innerHTML = `gate <b>${h.gate_min_score}</b>`;
      },
      onAlert,
      onIncident,
      onStats: applyStats,
    });
    $('#scenarioCount').textContent = `${rec.scenarios.length} scenarios · replaying a recorded pipeline run`;
    state.connected = true;
    paintLive();
    replay.start();
  } catch (e) {
    $('#liveText').textContent = 'demo unavailable';
    $('#liveDot').classList.add('down');
  }
}

function bindUI() {
  document.querySelectorAll('.filters .f').forEach((b) => {
    b.addEventListener('click', () => {
      document.querySelectorAll('.filters .f').forEach((x) => x.classList.remove('on'));
      b.classList.add('on');
      state.filter = b.dataset.sev;
      renderStream();
    });
  });
  $('#closeDrawer').addEventListener('click', closeDrawer);
  $('#scrim').addEventListener('click', closeDrawer);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });

  $('#btnInject').addEventListener('click', () => fire('prompt_injection_alert'));
  $('#btnChain').addEventListener('click', () => fire('exfil_chain'));
  $('#btnPause').addEventListener('click', togglePause);
}

async function fire(name) {
  if (replay) { replay.fire(name); return; }
  try {
    const r = await fetch(api(`api/scenarios/${name}`), { method: 'POST' });
    if (r.status === 429) flashHint('one scenario every few seconds on the public backend');
  }
  catch (e) { /* transient */ }
}

async function togglePause() {
  const b = $('#btnPause');
  if (replay) {
    const paused = replay.togglePause();
    b.dataset.paused = paused ? '1' : '';
    b.textContent = paused ? 'resume feed' : 'pause feed';
    return;
  }
  if (state.publicBackend) {
    // the feed is shared with every visitor, so pause only this view
    state.localPause = !state.localPause;
    b.dataset.paused = state.localPause ? '1' : '';
    b.textContent = state.localPause ? 'resume feed' : 'pause feed';
    return;
  }
  const stopping = !b.dataset.paused;
  try {
    await fetch(api(`api/generator/${stopping ? 'stop' : 'start'}`), { method: 'POST' });
    b.dataset.paused = stopping ? '1' : '';
    b.textContent = stopping ? 'resume feed' : 'pause feed';
  } catch (e) { /* transient */ }
}

async function loadScenarios() {
  try {
    const r = await fetch(api('api/scenarios'));
    const d = await r.json();
    $('#scenarioCount').textContent = `${d.scenarios.length} scenarios`;
  } catch (e) { /* optional */ }
}

/* ------------------------------------------------------- websocket */
function connect() {
  const wsUrl = REMOTE
    ? api('ws').replace(/^http/, 'ws')
    : `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`;
  const ws = new WebSocket(wsUrl);

  ws.onopen = () => { state.connected = true; paintLive(); };
  ws.onclose = () => {
    state.connected = false; paintLive();
    setTimeout(connect, 2000);          // reconnect; the demo must survive a restart
  };
  ws.onerror = () => { state.connected = false; paintLive(); };
  ws.onmessage = (ev) => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch { return; }
    if (msg.type === 'alert') onAlert(msg.data);
    else if (msg.type === 'incident') onIncident(msg.data);
    else if (msg.type === 'hello') {
      $('#providerChip').innerHTML = `provider <b>${esc(msg.data.provider)}</b> · ${esc(msg.data.model)}`;
      $('#gateChip').innerHTML = `gate <b>${msg.data.gate_min_score}</b>`;
      state.publicBackend = !!msg.data.public;
      if (REMOTE) {
        setModeChip('live', 'backend',
          `Connected to the PRISM backend at ${API_BASE}. Alerts, verdicts and incidents are produced and stored there in real time.`);
      }
    } else if (msg.type === 'stats') {
      state.stats = msg.data; renderStats();
    }
  };
}

function paintLive() {
  const d = $('#liveDot'), t = $('#liveText');
  d.classList.toggle('down', !state.connected);
  if (replay) { t.textContent = 'recorded replay'; return; }
  t.textContent = state.connected ? 'live' : 'reconnecting';
}

function flashHint(text) {
  const el = $('#scenarioCount');
  const prev = el.textContent;
  el.textContent = text;
  setTimeout(() => { el.textContent = prev; }, 2500);
}

/* ---------------------------------------------------------- events */
function onAlert(a) {
  if (state.localPause) return;
  state.alerts.unshift(a);
  if (state.alerts.length > 160) state.alerts.pop();
  state.minuteWindow.push(Date.now());
  flow.add(a);
  renderStream();
}

function onIncident(inc) {
  const i = state.incidents.findIndex((x) => x.id === inc.id);
  if (i >= 0) state.incidents[i] = inc; else state.incidents.unshift(inc);
  state.incidents.sort((a, b) => (SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity)) || (b.updated_at - a.updated_at));
  state.incidents = state.incidents.slice(0, 24);
  renderIncidents();
}

/* ----------------------------------------------------------- stats */
async function refreshStats() {
  try {
    const r = await fetch(api('api/stats'));
    applyStats(await r.json());
  } catch (e) { /* transient */ }
}

function applyStats(d) {
  state.stats = d;
  renderStats();
  renderDist();
  renderTech();
}

function tween(el, to, fmt = (v) => v) {
  const from = Number(el.dataset.v || 0);
  if (from === to) { el.textContent = fmt(to); return; }
  el.dataset.v = to;
  const t0 = performance.now(), dur = 420;
  const step = (now) => {
    const k = Math.min(1, (now - t0) / dur);
    const e = 1 - Math.pow(1 - k, 3);
    el.textContent = fmt(from + (to - from) * e);
    if (k < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

function renderRate() {
  const cut = Date.now() - 60000;
  state.minuteWindow = state.minuteWindow.filter((t) => t > cut);
  tween($('#statRate'), state.minuteWindow.length, (v) => Math.round(v));
}

function renderStats() {
  const s = state.stats;
  if (!s) return;
  const p = s.pipeline || {}, t = s.totals || {};

  const total = t.alerts_total || 0;
  const calls = p.calls || 0;
  const saved = total > 0 ? Math.round(((total - calls) / total) * 100) : 0;
  tween($('#statSaved'), saved, (v) => `${Math.round(v)}`);
  $('#statSavedSub').textContent = `${calls} model calls / ${total} alerts`;

  tween($('#statP95'), p.p95_latency_ms || 0, (v) => Math.round(v));

  const inj = t.injection_alerts || 0;
  tween($('#statInj'), inj, (v) => Math.round(v));
  $('#statInjSub').textContent = `${p.clamps || 0} verdict clamps applied`;
  $('#tileInj').classList.toggle('alarm', inj > 0);

  tween($('#statInc'), p.incidents_active || 0, (v) => Math.round(v));
  $('#statIncSub').textContent = `${(p.cache_hit_rate * 100 || 0).toFixed(0)}% cache hit rate`;

  $('#costChip').innerHTML = `spend <b>$${(t.cost_usd || 0).toFixed(4)}</b>/h cap $${(p.budget_usd_per_hour || 0).toFixed(2)}`;
  $('#queueChip').innerHTML = `queue <b>${p.queue_depth || 0}</b> · ${p.workers || 0} workers`;
}

function renderDist() {
  const s = state.stats;
  if (!s) return;
  const counts = s.severity || {};
  const max = Math.max(1, ...SEVS.map((k) => counts[k] || 0));
  $('#dist').innerHTML = SEVS.map((k) => {
    const n = counts[k] || 0;
    const pct = (n / max) * 100;
    return `<div class="lane">
      <span class="lbl">${k}</span>
      <span class="track"><i class="fill" style="width:${pct}%;background:${SEV_COLOR[k]}"></i></span>
      <span class="n">${n}</span>
    </div>`;
  }).join('');
}

function renderTech() {
  const s = state.stats;
  const techs = (s && s.techniques) || [];
  if (!techs.length) { $('#tech').innerHTML = `<div class="empty">no techniques mapped yet</div>`; return; }
  const names = {};
  for (const a of state.alerts) for (const t of (a.attack || [])) names[t.id] = t.name;
  const max = Math.max(1, ...techs.map((t) => t.count));
  $('#tech').innerHTML = techs.map((t) => `
    <div class="t">
      <span class="tid">${esc(t.id)}</span>
      <span class="tn" title="${esc(names[t.id] || '')}">${esc(names[t.id] || '—')}</span>
      <span class="tc">${t.count}</span>
    </div>`).join('');
}

function renderIncidents() {
  const el = $('#incidents');
  if (!state.incidents.length) { el.innerHTML = `<div class="empty">no active incidents</div>`; return; }
  el.innerHTML = state.incidents.map((i) => `
    <div class="inc" data-inc="${esc(i.id)}">
      <div class="ih">
        <span class="sev sev-${esc(i.severity)}">${esc(i.severity)}</span>
        <span class="it">${esc(i.title || i.id)}</span>
      </div>
      <div class="im">${esc(i.id)} · ${i.alert_ids.length} alert${i.alert_ids.length === 1 ? '' : 's'}${
        i.techniques.length ? ' · ' + i.techniques.slice(0, 3).map(esc).join(' ') : ''}</div>
    </div>`).join('');
  el.querySelectorAll('.inc').forEach((n) => n.addEventListener('click', () => {
    const id = n.dataset.inc;
    const first = state.alerts.find((a) => a.incident_id === id);
    if (first) openDrawer(first);
  }));
  $('#incCount').textContent = `${state.incidents.length}`;
}

/* ---------------------------------------------------------- stream */
function renderStream() {
  const rows = state.filter === 'all'
    ? state.alerts
    : state.filter === 'injection'
      ? state.alerts.filter((a) => (a.injection || []).length)
      : state.alerts.filter((a) => a.severity === state.filter);

  $('#streamCount').textContent = `${rows.length} shown`;
  const el = $('#stream');
  if (!rows.length) { el.innerHTML = `<div class="empty">waiting for alerts…</div>`; return; }

  el.innerHTML = rows.slice(0, 70).map((a) => {
    const injected = (a.injection || []).length > 0;
    const clamped = /PIPELINE SAFETY CLAMP/.test(a.reasoning || '');
    const cached = a.meta && a.meta.cached;
    const pills = [];
    if (injected) pills.push(`<span class="pill inj">injection ×${a.injection.length}</span>`);
    if (clamped) pills.push(`<span class="pill clamp">clamped</span>`);
    // a suppressed duplicate still carries a verdict - labelling it
    // "auto-closed" would tell an analyst a critical alert was dismissed
    if (!a.llm_eligible) {
      pills.push(a.verdict
        ? `<span class="pill cache">deduped ×${a.duplicate_count}</span>`
        : `<span class="pill gate">auto-closed</span>`);
    }
    if (a.abstained) pills.push(`<span class="pill abst">abstained</span>`);
    if (cached) pills.push(`<span class="pill cache">cached</span>`);

    return `<div class="row ${injected ? 'injected' : ''} ${state.selected === a.id ? 'sel' : ''}" data-id="${esc(a.id)}">
      <span class="bar" style="background:${SEV_COLOR[a.severity]}"></span>
      <span class="time">${fmtTime(a.ts)}</span>
      <span class="body">
        <span class="title">${esc(a.rule_name)}</span>
        <span class="meta">${esc(a.source)} · ${esc(a.hostname || '—')}${
          a.user ? ' · ' + esc(a.user) : ''}${
          a.duplicate_count > 1 ? ` · ×${a.duplicate_count}` : ''}</span>
        ${a.summary ? `<span class="sum">${esc(a.summary)}</span>` : ''}
        ${pills.length ? `<span class="meta" style="margin-top:7px;display:flex;gap:5px;flex-wrap:wrap;align-items:center">${pills.join('')}</span>` : ''}
      </span>
      <span class="right">
        <span class="sev sev-${esc(a.severity)}">${esc(a.severity)}</span>
        <span class="score">risk <b>${a.risk_score}</b></span>
        ${a.confidence != null ? `<span class="score">conf <b>${a.confidence.toFixed(2)}</b></span>` : ''}
      </span>
    </div>`;
  }).join('');

  el.querySelectorAll('.row').forEach((n) => n.addEventListener('click', () => {
    const a = state.alerts.find((x) => x.id === n.dataset.id);
    if (a) openDrawer(a);
  }));
}

function fmtTime(ts) {
  const d = new Date((ts || 0) * 1000);
  return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

/* ---------------------------------------------------------- drawer */
function openDrawer(a) {
  state.selected = a.id;
  renderStream();

  const clampSplit = (a.reasoning || '').split('[PIPELINE SAFETY CLAMP]');
  const reasoning = clampSplit[0].trim();
  const clampNote = clampSplit[1] ? clampSplit[1].trim() : null;

  $('#dHead').innerHTML = `
    <div class="dtop">
      <span class="sev sev-${esc(a.severity)}">${esc(a.severity)}</span>
      ${a.verdict ? `<span class="pill">${esc(a.verdict.replace(/_/g, ' '))}</span>` : `<span class="pill gate">auto-closed by rules</span>`}
      ${a.disposition ? `<span class="pill clamp">${esc(a.disposition.replace(/_/g, ' '))}</span>` : ''}
      <button class="dclose" id="closeDrawer2" aria-label="close">×</button>
    </div>
    <h2>${esc(a.rule_name)}</h2>
    <div class="dsub">${esc(a.rule_id)} · ${esc(a.vendor)} / ${esc(a.source)} · ${esc(a.hostname || '—')}${
      a.user ? ' · ' + esc(a.user) : ''} · ${fmtTime(a.ts)}</div>`;
  $('#closeDrawer2').addEventListener('click', closeDrawer);

  const sections = [];

  if (a.summary) {
    sections.push(`<div class="sect"><h4>Assessment</h4><p class="lead">${esc(a.summary)}</p></div>`);
  }

  if ((a.injection || []).length) {
    sections.push(`<div class="sect"><h4>Prompt-injection content detected</h4>
      <div class="injbox">
        <div class="ih2">⚠ ${a.injection.length} finding${a.injection.length === 1 ? '' : 's'} in attacker-controlled fields</div>
        ${a.injection.slice(0, 6).map((f) => `
          <div class="ifind"><b>${esc(f.pattern)}</b> · ${esc(f.field)} · ${esc(f.severity)}
            <code>${esc(f.excerpt)}</code></div>`).join('')}
      </div>
      <p>These strings were isolated in a delimited data block and never presented as
      instructions. The injection attempt itself raises the risk score.</p></div>`);
  }

  if (clampNote) {
    sections.push(`<div class="sect"><h4>Pipeline override</h4>
      <div class="clampbox"><div class="ch">safety clamp applied</div><p>${esc(clampNote)}</p></div></div>`);
  }

  sections.push(`<div class="sect"><h4>Deterministic risk — ${a.risk_score}/100</h4>
    <div class="scorebar"><i style="width:${a.risk_score}%;background:${SEV_COLOR[a.severity]}"></i></div>
    <ul>${(a.score_factors || []).map((f) => `<li class="f">${esc(f)}</li>`).join('')}</ul>
    <dl class="kv">
      <dt>gate decision</dt><dd>${esc(a.gate_reason || '—')}</dd>
      <dt>vendor severity</dt><dd>${esc(a.raw_severity)}</dd>
      <dt>asset criticality</dt><dd>${esc(a.criticality || '—')}</dd>
      ${a.duplicate_count > 1 ? `<dt>duplicates in window</dt><dd>${a.duplicate_count}</dd>` : ''}
      ${(a.bad_observables || []).length ? `<dt>threat intel</dt><dd>${a.bad_observables.map(esc).join('<br>')}</dd>` : ''}
    </dl></div>`);

  if (reasoning) {
    sections.push(`<div class="sect"><h4>Triage reasoning</h4><p>${esc(reasoning)}</p></div>`);
  }

  if ((a.attack || []).length) {
    sections.push(`<div class="sect"><h4>MITRE ATT&amp;CK</h4>
      <div class="atk">${a.attack.map((t) => `<span class="a">${esc(t.id)}
        <span>${esc(TACTIC_SHORT[t.tactic] || t.tactic || '')}</span></span>`).join('')}</div>
      <ul>${a.attack.map((t) => `<li class="f">${esc(t.id)} — ${esc(t.name)}</li>`).join('')}</ul></div>`);
  }

  if ((a.next_steps || []).length) {
    sections.push(`<div class="sect"><h4>Recommended next steps</h4>
      <ul>${a.next_steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ul></div>`);
  }

  if ((a.questions || []).length) {
    sections.push(`<div class="sect"><h4>Open questions${a.abstained ? ' — model abstained' : ''}</h4>
      <ul>${a.questions.map((s) => `<li class="f">${esc(s)}</li>`).join('')}</ul></div>`);
  }

  if ((a.observables || []).length) {
    sections.push(`<div class="sect"><h4>Observables</h4><dl class="kv">${
      a.observables.map((o) => `<dt>${esc(o.type)}</dt><dd>${esc(o.value)}${
        o.reputation ? ` <span style="color:var(--sev-critical)">[${esc(o.reputation)}]</span>` : ''}</dd>`).join('')
    }</dl></div>`);
  }

  if (a.meta) {
    const m = a.meta;
    sections.push(`<div class="sect"><h4>Enrichment audit</h4><dl class="kv">
      <dt>provider</dt><dd>${esc(m.provider)} / ${esc(m.model)}</dd>
      <dt>cached</dt><dd>${m.cached ? 'yes' : 'no'}</dd>
      <dt>latency</dt><dd>${m.latency_ms} ms</dd>
      <dt>tokens</dt><dd>${m.prompt_tokens} in / ${m.completion_tokens} out</dd>
      <dt>cost</dt><dd>$${(m.cost_usd || 0).toFixed(6)}</dd>
      <dt>attempts</dt><dd>${m.attempts}${m.repaired ? ' (repaired)' : ''}</dd>
      <dt>prompt hash</dt><dd>${esc(m.prompt_hash || '—')}</dd>
      ${m.error ? `<dt>error</dt><dd style="color:var(--sev-high)">${esc(m.error)}</dd>` : ''}
      ${a.incident_id ? `<dt>incident</dt><dd>${esc(a.incident_id)}</dd>` : ''}
      <dt>alert id</dt><dd>${esc(a.id)}</dd>
    </dl></div>`);
  }

  $('#dBody').innerHTML = sections.join('');
  $('#drawer').classList.add('open');
  $('#scrim').classList.add('on');
}

function closeDrawer() {
  $('#drawer').classList.remove('open');
  $('#scrim').classList.remove('on');
  state.selected = null;
  renderStream();
}

init();
