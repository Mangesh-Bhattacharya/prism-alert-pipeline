# Contributing

Thanks for your interest in PRISM.

## Setup

```bash
pip install -e ".[dev]"
pytest -q
prism evaluate              # offline rules provider, no API key needed
prism evaluate --adversarial
```

Python 3.11 or newer. The default provider is a deterministic rules
engine, so everything runs offline with no API key.

## Guidelines

- Keep changes small and reviewable, with tests for behaviour changes.
- Alert content is attacker-controlled: never paste raw alert fields into
  a prompt, and never let model output lower severity past the
  deterministic floor. Guard/clamp changes need an adversarial test case.
- Use synthetic data only — no real credentials, keys, or production
  alerts in code, tests, or issues.
- Report security issues privately (see SECURITY.md), not in public
  issues.
