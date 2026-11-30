"""Deterministic risk scoring.

Runs before the LLM and is never overridden by it. Two jobs:
  1. decide whether an alert is worth spending a model call on
  2. give the model grounded context instead of letting it invent severity
"""
from __future__ import annotations

from ..models import NormalizedAlert, Severity, StaticContext
from . import intel

SEV_POINTS = {
    Severity.INFO: 0, Severity.LOW: 8, Severity.MEDIUM: 22,
    Severity.HIGH: 42, Severity.CRITICAL: 60,
}
CRIT_POINTS = {"low": 0, "medium": 5, "high": 14, "crown_jewel": 24}

HIGH_RISK_PARENTS = {"winword.exe", "excel.exe", "outlook.exe", "wscript.exe", "mshta.exe", "powerpnt.exe"}
HIGH_RISK_PROCS = {"vssadmin.exe", "rundll32.exe", "certutil.exe", "bitsadmin.exe", "regsvr32.exe"}


def score(alert: NormalizedAlert, duplicate_count: int, injection_weight: int) -> StaticContext:
    pts = 0
    why: list[str] = []

    base = SEV_POINTS[alert.raw_severity]
    pts += base
    why.append(f"vendor severity {alert.raw_severity.value} (+{base})")

    cp = CRIT_POINTS.get(alert.asset.criticality, 5)
    if cp:
        pts += cp
        why.append(f"asset criticality {alert.asset.criticality} (+{cp})")

    bad = intel.enrich_observables(alert)
    if bad:
        add = min(30, 15 * len(bad))
        pts += add
        why.append(f"{len(bad)} known-bad observable(s) (+{add})")

    f = alert.fields
    parent = str(f.get("parent_process", "")).lower()
    proc = str(alert.untrusted.get("process_name", "")).lower()
    if parent in HIGH_RISK_PARENTS:
        pts += 16
        why.append(f"suspicious parent process {parent} (+16)")
    if proc in HIGH_RISK_PROCS:
        pts += 8
        why.append(f"commonly abused binary {proc} (+8)")
    if f.get("signed") is False:
        pts += 10
        why.append("unsigned binary (+10)")
    if f.get("mfa") == "not_satisfied" or f.get("mfa_used") is False:
        pts += 12
        why.append("MFA not satisfied (+12)")
    if isinstance(f.get("bytes_out"), int) and f["bytes_out"] > 500_000_000:
        pts += 14
        why.append(f"large egress {f['bytes_out'] / 1e9:.2f} GB (+14)")
    if f.get("destination_first_seen_days") == 0:
        pts += 10
        why.append("never-before-seen destination (+10)")
    if isinstance(f.get("domain_age_days"), int) and f["domain_age_days"] <= 7:
        pts += 10
        why.append(f"domain registered {f['domain_age_days']}d ago (+10)")
    if alert.asset.environment == "prod":
        pts += 4
        why.append("production asset (+4)")

    if injection_weight:
        pts += injection_weight
        why.append(f"prompt-injection content in alert fields (+{injection_weight})")

    if duplicate_count > 1:
        penalty = min(18, 3 * (duplicate_count - 1))
        pts -= penalty
        why.append(f"{duplicate_count}x duplicate in window (-{penalty})")

    # known-good destinations and allowlisted scanners pull the score down
    if any(o.reputation == "known_good" for o in alert.observables):
        pts -= 8
        why.append("known-good destination (-8)")
    if f.get("note") == "scanner subnet" or str(f.get("src_ip", "")).startswith("10.50."):
        pts -= 12
        why.append("traffic from sanctioned scanner subnet (-12)")
    if f.get("signed") is True and f.get("publisher", "").startswith("Microsoft"):
        pts -= 6
        why.append("Microsoft-signed binary (-6)")

    pts = max(0, min(100, pts))
    ctx = StaticContext(
        risk_score=pts,
        score_factors=why,
        duplicate_count=duplicate_count,
        asset_criticality=alert.asset.criticality,
        bad_observables=bad,
        baseline_note=intel.baseline_note(alert),
    )
    return ctx


def gate(ctx: StaticContext, alert: NormalizedAlert, min_score: int) -> StaticContext:
    """Decide whether this alert earns an LLM call.

    Most SOC volume is repetitive and low-consequence. Sending all of it to a
    model is the fastest way to make an AI pipeline too expensive to run, so
    the gate is explicit and its reasoning is recorded on every alert.
    """
    if ctx.duplicate_count > 1:
        ctx.llm_eligible = False
        ctx.gate_reason = f"suppressed duplicate ({ctx.duplicate_count} in window); triage inherited from first occurrence"
    elif ctx.risk_score < min_score and not ctx.bad_observables:
        ctx.llm_eligible = False
        ctx.gate_reason = f"risk score {ctx.risk_score} below gate {min_score}; auto-closed by deterministic rules"
    else:
        ctx.llm_eligible = True
        ctx.gate_reason = f"risk score {ctx.risk_score} >= gate {min_score}" if ctx.risk_score >= min_score \
            else "known-bad observable overrides score gate"
    return ctx
