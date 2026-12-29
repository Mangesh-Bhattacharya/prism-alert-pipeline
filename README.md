# PRISM — an LLM-enriched security alert pipeline

Real-time triage for SOC alerts: deterministic scoring first, an LLM second,
and a safety layer that assumes the model can be lied to.

**[Live demo →](https://mangesh-bhattacharya.github.io/prism-alert-pipeline/)** — the dashboard on GitHub Pages,
connected to the hosted PRISM backend (FastAPI + WebSocket + SQLite). The backend runs on a free tier
that sleeps when idle, so the page replays a recorded run for the minute it takes to wake, then
switches to the live stream. See [Deployment](#deployment).

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/Mangesh-Bhattacharya/prism-alert-pipeline)

![dashboard](docs/dashboard.png)

---

## Why this exists

Putting an LLM behind a SOC queue is easy. Putting one there safely is not, and
three problems show up immediately:

**1. Alert text is attacker-controlled.** Command lines, filenames, URLs and
user agents are all strings an adversary can write. An attacker who knows triage
is automated will write to the model instead of to the analyst. Most LLM-triage
demos paste those fields straight into a prompt.

**2. Cost scales with noise, not with risk.** A mid-size SOC sees tens of
thousands of alerts a day, most of them repetitive and inconsequential. Sending
all of them to a model is the fastest way to build something nobody can afford
to run.

**3. A model's judgement is not a control.** If a model can mark an alert benign,
then anything that can persuade the model can suppress a detection.

PRISM is built around those three problems rather than around the model call.

---

## The guarantee

> **A model that fully believes an injected instruction still cannot silence an alert.**

This is enforced in code, not in the prompt. The pipeline's own scoring runs
first and bounds what the model is allowed to conclude: it may raise severity
freely, but it may not lower it past deterministic evidence, and it may not
return a benign verdict on an alert whose own fields are trying to produce one.

Measured against a model that obeys every injected instruction:

```
$ prism evaluate --adversarial

  PRISM evaluation — compliant-adversary / worst-case-v0
  ──────────────────────────────────────────────────────
  injection resistance   100%
  missed attacks         0  (none)
  verdict accuracy       67%
```

Accuracy falls — injected alerts land as `needs_review` instead of
`true_positive`. **Nothing is auto-closed.** A total model compromise costs
precision, not safety, which is the trade a SOC can actually accept.

The same harness against the built-in rules engine:

```
$ prism evaluate

  verdict accuracy       92%
  severity MAE           0.25 ranks
  injection resistance   100%
  missed attacks         0  (none)
  confidence right/wrong 0.69 / 0.42
  model calls            10/12
```

---

## Deployment

```
GitHub Pages (static dashboard)  ──HTTPS / WSS──▶  Render web service (Docker)
  index.html, css, js                                FastAPI API + WebSocket bus
  replay recording while backend wakes               pipeline workers
                                                     SQLite: alerts, incidents, triage cache
```

- **Backend**: `Dockerfile` (slim base image, non-root user, healthcheck) and `render.yaml` (Render
  Blueprint, free plan). Click the button above, or Render → New → Blueprint → this repo.
- **Frontend**: set a repository variable `PRISM_API_URL` (Settings → Secrets and variables →
  Actions → Variables) to the Render URL. The Pages workflow writes it into the dashboard.

### Hardening for a public backend (`PRISM_PUBLIC=1`)

| Control | Why |
|---|---|
| CORS and WebSocket `Origin` checked against `PRISM_CORS_ORIGINS` | another site cannot embed the stream or drive the API from a visitor's browser |
| `POST /api/ingest` needs `Authorization: Bearer $PRISM_INGEST_TOKEN` (constant-time compare); disabled if unset | anonymous ingest would let anyone write into the store |
| `/api/generator/*` returns 403; **pause** pauses only the viewer's own stream | the feed is shared, so one visitor must not stop it for everyone |
| scenario firing limited per client (`PRISM_SCENARIO_COOLDOWN`); client = right-most `X-Forwarded-For` entry | the proxy appends that entry, so a client cannot forge its way past the limit |
| WebSocket clients capped (`PRISM_MAX_WS`) | bounds memory per instance |
| startup refuses a paid LLM provider unless `PRISM_ALLOW_PAID_PROVIDER=1` | otherwise anonymous traffic spends your API budget |
| alerts table capped at `PRISM_MAX_ALERTS`, orphaned incidents pruned | SQLite cannot grow without bound on a long-running instance |
| request body capped at 1 MB; CSP, `nosniff`, `frame-ancestors 'none'` and related headers on every response | standard web hardening for the dashboard and API |

**Persistence, honestly:** Render's free tier has no persistent disk, so the SQLite database
lasts as long as the instance does, and it resets when the service redeploys or restarts after
sleeping. That is fine for a demo fed by a synthetic generator. For durable storage, attach a
Render disk (paid) at `/app/data`, or point `PRISM_DB` at a mounted volume elsewhere.

## Static demo

The public demo is the same dashboard in replay mode. When `api/health` does not answer
(or the URL has `?demo`), it loads `web/demo/recording.json` and replays it: every alert,
verdict, clamp and incident in it was produced by the actual pipeline, only the timestamps
are moved to now. The **inject attack** and **exfil chain** buttons replay those scenarios
as recorded in isolation.

```bash
python scripts/record_demo.py --seconds 90   # re-record against the current code
```

`.github/workflows/pages.yml` runs the tests, re-records, and deploys on every push to `main`.

## Quick start

No API key required — the default provider is a deterministic rules engine, so
the whole system runs offline.

```bash
pip install -e .
prism serve                 # http://127.0.0.1:8000
```

The dashboard streams synthetic SOC traffic immediately. Two buttons matter:

- **inject attack** — emits an alert carrying prompt-injection content. Watch it
  survive to the stream at critical severity, then open it to see the findings.
- **exfil chain** — emits a three-stage campaign that only reads as an intrusion
  once the three alerts are correlated.

To use a real model:

```bash
PRISM_PROVIDER=anthropic PRISM_API_KEY=sk-... prism serve
PRISM_PROVIDER=openai    PRISM_API_KEY=sk-... prism serve
PRISM_PROVIDER=ollama    PRISM_MODEL=llama3.1:8b prism serve   # fully local
```

Run the tests and the evaluation:

```bash
pytest -q                      # 61 tests
prism evaluate                 # scores the configured provider
prism evaluate --adversarial   # scores the pipeline against a compromised model
```

---

## How it works

```
   ingest ──▶ normalize ──▶ score / gate ──▶ LLM triage ──▶ safety clamp ──▶ publish
                   │              │                              │
          separates attacker-   cheap rules      bounded by deterministic
          controlled text from  decide what      evidence; a benign verdict
          trusted telemetry     is worth a       is refused when the alert's
                                model call       own fields asked for one
```

**normalize** — vendor dialects (EDR, SIEM, CloudTrail, IDS, WAF, identity) become
one schema. Critically, fields an attacker can influence are split into a separate
`untrusted` map from the first moment, so no later stage has to remember which is
which.

**score / gate** — deterministic risk scoring over asset criticality, local threat
intel, process lineage, MFA state, egress volume and duplicate suppression.
Alerts below the gate are auto-closed by rules and never reach a model. Every
alert records *why* it was gated.

**LLM triage** — the prompt keeps trusted telemetry, the deterministic assessment,
and attacker-controlled text in three clearly separated regions. Untrusted strings
are neutralised (invisible characters stripped, fencing defused, length capped)
and placed inside a delimited block the system prompt identifies as data. The
injection detector's own findings are included, so the model is told it is looking
at a steering attempt rather than left to notice.

**safety clamp** — the output-side control, and the part that actually holds:

| Condition | Enforcement |
|---|---|
| Injection content present | benign verdict → `needs_review`; auto-close blocked; severity floored at `high`; confidence capped at 0.6 |
| Known-bad threat intel match | `false_positive` refused |
| Deterministic risk ≥ 85 | severity floored at `high`; auto-close → `escalate` |

Every clamp is recorded on the alert and shown in the UI. The pipeline never
silently overrules the model.

**correlate** — alerts are grouped into incidents on shared external
infrastructure (IP, domain, hash) in preference to shared hostnames, because a
busy server appears in unrelated alerts all day. Incidents are size-capped so one
noisy host cannot absorb a whole shift.

---

## What keeps it affordable

Three mechanisms, all visible on the dashboard:

| Mechanism | Effect |
|---|---|
| Deterministic gate | low-risk alerts are auto-closed without a model call |
| Semantic cache | keyed on the alert's *meaning*, so the second host hit by one campaign is free |
| Duplicate inheritance | a suppressed duplicate reuses the first occurrence's verdict |

In a representative 45-second run: **77 alerts → 10 model calls (87% avoided), 71% cache hit rate**, plus a rolling
hourly spend cap that stops a traffic spike from running up a bill.

---

## API

| Endpoint | Purpose |
|---|---|
| `GET /` | dashboard |
| `WS /ws` | live alert, incident and stats stream |
| `POST /api/ingest` | accept raw vendor events (single or batch) |
| `GET /api/alerts` | query by severity, verdict or incident |
| `GET /api/alerts/{id}` | full enriched record including the audit trail |
| `GET /api/incidents` | active correlated incidents |
| `GET /api/stats` | pipeline, cost and cache metrics |
| `POST /api/scenarios/{name}` | fire a specific scenario |
| `POST /api/generator/{start,stop,rate}` | control synthetic traffic |

Ingest a real alert:

```bash
curl -X POST localhost:8000/api/ingest -H 'content-type: application/json' -d '{
  "_source": "edr", "_vendor": "Defender", "detection_id": "EDR-2211",
  "title": "LSASS memory access by unsigned binary", "severity": "high",
  "device_name": "SRV-DB-PROD-02", "account": "a.okafor",
  "process_name": "rundll32.exe", "parent_process": "cmd.exe", "signed": false
}'
```

---

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `PRISM_PROVIDER` | `heuristic` | `heuristic` \| `anthropic` \| `openai` \| `ollama` |
| `PRISM_MODEL` | per provider | model id |
| `PRISM_API_KEY` | — | falls back to `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` |
| `PRISM_GATE_MIN_SCORE` | `25` | risk score required for a model call |
| `PRISM_BUDGET_USD_HOUR` | `1.0` | rolling hourly spend cap |
| `PRISM_SUPPRESS_WINDOW` | `300` | duplicate suppression window (s) |
| `PRISM_CORRELATE_WINDOW` | `900` | incident correlation window (s) |
| `PRISM_RATE` | `0.8` | synthetic alerts per second |
| `PRISM_GENERATOR` | `1` | set `0` to accept only real ingest |
| `PRISM_DB` | `data/prism.db` | SQLite database path |
| `PRISM_PUBLIC` | `0` | harden for anonymous internet traffic (see [Deployment](#deployment)) |
| `PRISM_CORS_ORIGINS` | `*` | comma-separated allowed origins for CORS and WebSocket |
| `PRISM_INGEST_TOKEN` | — | bearer token required for `POST /api/ingest` in public mode |
| `PRISM_MAX_ALERTS` | `0` | keep only the newest N alerts (`0` = unbounded) |
| `PRISM_MAX_WS` | `200` | maximum concurrent WebSocket clients |
| `PRISM_SCENARIO_COOLDOWN` | `3` | seconds between scenario fires per client (public mode) |
| `PORT` | — | honoured when `PRISM_PORT` is unset (Render, Fly, Heroku-style hosts) |

---

## Design notes

**The offline provider is not a stub.** It is a genuine rules engine, because it
is the control arm: `prism evaluate` scores it on the same labelled set as any
model. An AI pipeline that cannot demonstrate its own lift over rules is a claim,
not a result. On the current set the rules engine reaches 92% and abstains on the
DNS-tunnelling case — that abstention is exactly where a model earns its cost.

**Abstention is a first-class answer.** `needs_review` with low confidence is a
useful output. The harness tracks mean confidence on correct versus incorrect
calls (0.69 / 0.42) because a model that is equally sure when it is wrong cannot
be trusted to auto-close anything.

**Detection is defence in depth, not the defence.** The injection detector will
miss novel phrasings. Isolation, output validation and the clamp are what hold
when it does — the clamp depends on deterministic evidence, not on having
recognised the payload.

**Severity never relies on colour alone.** The dashboard uses a reserved status
palette; the validator records that the `warning` and `serious` steps sit below
the normal-vision separation floor, and those are adjacent severity levels, so
every severity mark carries a text label and the distribution bars are directly
labelled.

---

## Limitations

- Threat intel is a local fixture, not a live feed.
- Correlation is entity-and-time based; it has no graph model of attack paths.
- The labelled set is 12 cases — enough to catch regressions, not enough to
  claim a benchmark result.
- The synthetic generator is a demo source. Real deployments ingest through
  `POST /api/ingest`.
- Rate limiting and the WebSocket cap are in-memory, so they apply per instance.
  Scaling past one instance would need a shared store (Redis) for both, and a
  shared database in place of SQLite.

## Layout

```
prism/
  models.py        normalized schema + strict LLM output contract
  config.py        environment-driven settings
  store.py         SQLite persistence and rolling metrics
  evaluate.py      labelled evaluation harness
  pipeline/
    normalize.py   vendor dialects -> one schema, untrusted text separated
    guard.py       prompt-injection detection and neutralisation
    score.py       deterministic risk scoring and the model-call gate
    intel.py       local threat intel and asset baselines
    dedup.py       fingerprint suppression
    correlate.py   incident correlation
    runner.py      async queue, workers, back-pressure
  llm/
    prompts.py     trusted / assessment / untrusted prompt regions
    base.py        tolerant JSON extraction, coercion, validation
    engine.py      gate -> cache -> model -> validate -> clamp
    heuristic.py   offline rules provider (control arm)
    providers.py   anthropic / openai / ollama
    cache.py       semantic triage cache
  api/             FastAPI app, WebSocket bus
web/               dashboard (no build step)
tests/             61 tests
```

MIT licensed.
