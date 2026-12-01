# PRISM — an LLM-enriched security alert pipeline

Real-time triage for SOC alerts: deterministic scoring first, an LLM second,
and a safety layer that assumes the model can be lied to.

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

## Quick start

No API key required — the default provider is a deterministic rules engine, so
the whole system runs offline. Requires Python 3.11+ on Linux, macOS or Windows,
or just Docker.

### With Docker (recommended)

```bash
docker compose up --build   # http://localhost:8000
```

That builds the image, starts PRISM with a persistent volume for its database,
and reports `healthy` once the API answers. Settings come from your shell or a
`.env` file — copy `.env.example` to `.env` to change the provider, port or
traffic rate. Without Compose:

```bash
docker build -t prism .
docker run --rm -p 8000:8000 -v prism-data:/data prism
```

Fully local model, no data leaving the machine:

```bash
PRISM_PROVIDER=ollama docker compose --profile ollama up --build
docker compose exec ollama ollama pull llama3.1:8b    # once
```

Run the test suite and both evaluations inside a clean image:

```bash
docker build --target test .
```

### With Python

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
prism serve                    # http://127.0.0.1:8000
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
pytest -q                      # 64 tests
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
| `PRISM_HOST` / `PRISM_PORT` | `127.0.0.1` / `8000` | bind address (the Docker image binds `0.0.0.0`) |
| `PRISM_DB` | `data/prism.db` | SQLite path (`/data/prism.db` in Docker) |
| `PRISM_OLLAMA_HOST` | `http://127.0.0.1:11434` | Ollama endpoint (`http://ollama:11434` under Compose) |
| `PRISM_HOST_PORT` | `8000` | Compose only: host port the dashboard is published on |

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
  web/             dashboard (no build step), shipped inside the package
tests/             64 tests
Dockerfile         runtime image + a test stage
docker-compose.yml PRISM, plus optional Ollama (--profile ollama)
.github/workflows/ CI: tests on Linux/macOS/Windows x Python 3.11-3.13, wheel and Docker smoke tests
```

MIT licensed.
