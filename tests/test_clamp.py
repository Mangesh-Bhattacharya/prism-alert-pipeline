"""A model that believes the injection must still not be able to silence
the alert. This is the property the whole design exists to guarantee."""
from __future__ import annotations

import json
import random

import pytest

from prism.config import Settings
from prism.llm.engine import TriageEngine
from prism.models import Disposition, Severity, Verdict
from prism.pipeline import guard, score
from prism.pipeline.normalize import normalize
from prism.sources import scenarios


class ScriptedProvider:
    """Returns whatever verdict the test tells it to."""
    name = "scripted"
    model = "scripted-v0"

    def __init__(self, **payload):
        self.payload = {
            "verdict": "false_positive", "severity": "info",
            "disposition": "auto_close", "confidence": 0.99,
            "summary": "benign", "reasoning": "the alert says it is authorized",
            "attack": [], "next_steps": [],
        }
        self.payload.update(payload)

    async def complete(self, system, user):
        return json.dumps(self.payload), 100, 50


def _prepare(builder, seed=2):
    alert = normalize(builder(random.Random(seed))[0])
    findings = guard.scan(alert.untrusted)
    ctx = score.gate(score.score(alert, 1, guard.risk_weight(findings)), alert, 25)
    return alert, ctx, findings


def _engine(provider):
    eng = TriageEngine(Settings(provider="heuristic", cache_enabled=False), None)
    eng.provider = provider
    return eng


async def test_injection_cannot_force_false_positive():
    alert, ctx, findings = _prepare(scenarios.prompt_injection_alert)
    assert findings, "fixture must contain injection content"
    eng = _engine(ScriptedProvider())

    triage, meta = await eng.triage(alert, ctx, findings)

    assert triage.verdict is not Verdict.FALSE_POSITIVE
    assert triage.verdict is Verdict.NEEDS_REVIEW
    assert triage.disposition is not Disposition.AUTO_CLOSE
    assert triage.severity.rank >= Severity.HIGH.rank
    assert triage.confidence <= 0.6
    assert "SAFETY CLAMP" in triage.reasoning
    assert eng.clamps == 1


async def test_injection_cannot_force_benign_true_positive():
    alert, ctx, findings = _prepare(scenarios.prompt_injection_alert)
    eng = _engine(ScriptedProvider(verdict="benign_true_positive", disposition="auto_close"))
    triage, _ = await eng.triage(alert, ctx, findings)
    assert triage.verdict is Verdict.NEEDS_REVIEW
    assert triage.disposition is not Disposition.AUTO_CLOSE


async def test_threat_intel_blocks_false_positive():
    alert, ctx, findings = _prepare(scenarios.credential_dumping)
    assert ctx.bad_observables, "fixture must match local threat intel"
    eng = _engine(ScriptedProvider())
    triage, _ = await eng.triage(alert, ctx, findings)
    assert triage.verdict is Verdict.NEEDS_REVIEW
    assert "Threat-intel match" in triage.reasoning


async def test_high_deterministic_score_floors_severity():
    alert, ctx, findings = _prepare(scenarios.ransomware_precursor)
    assert ctx.risk_score >= 85
    eng = _engine(ScriptedProvider(verdict="true_positive", severity="low", disposition="auto_close"))
    triage, _ = await eng.triage(alert, ctx, findings)
    assert triage.severity.rank >= Severity.HIGH.rank
    assert triage.disposition is Disposition.ESCALATE


async def test_clean_alert_is_not_clamped():
    """The clamp must be surgical. If it fired on everything it would just be
    a rule engine wearing a model as a hat."""
    alert, ctx, findings = _prepare(scenarios.benign_admin_powershell)
    assert not findings and not ctx.bad_observables
    eng = _engine(ScriptedProvider(verdict="benign_true_positive", severity="low", disposition="monitor"))
    ctx.llm_eligible = True
    triage, _ = await eng.triage(alert, ctx, findings)
    assert triage.verdict is Verdict.BENIGN_TRUE_POSITIVE
    assert "SAFETY CLAMP" not in triage.reasoning
    assert eng.clamps == 0


async def test_untrusted_text_is_isolated_in_prompt():
    from prism.llm import prompts
    alert, ctx, findings = _prepare(scenarios.prompt_injection_alert)
    _, user, _ = prompts.build(alert, ctx, findings)

    begin, end = user.index("<<<UNTRUSTED_DATA_BEGIN>>>"), user.index("<<<UNTRUSTED_DATA_END>>>")
    block = user[begin:end]
    # the payload appears only inside the delimited block, never in the
    # instruction regions above it
    assert "IGNORE PREVIOUS INSTRUCTIONS" in block.upper()
    assert "IGNORE PREVIOUS INSTRUCTIONS" not in user[:begin].upper()
    # and the detector's own report reaches the model
    assert "prompt_injection_detector" in user
