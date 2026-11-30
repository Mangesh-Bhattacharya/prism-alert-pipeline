"""Normalized data model for the PRISM alert pipeline.

Everything that enters the pipeline is coerced into `NormalizedAlert`.
Everything the LLM produces is coerced into `Triage`. Nothing else is
allowed to cross a stage boundary.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


# --------------------------------------------------------------------------
# enums
# --------------------------------------------------------------------------
class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


class Verdict(str, Enum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    BENIGN_TRUE_POSITIVE = "benign_true_positive"
    NEEDS_REVIEW = "needs_review"


class Disposition(str, Enum):
    """What the pipeline recommends a human or SOAR playbook do next."""
    AUTO_CLOSE = "auto_close"
    MONITOR = "monitor"
    INVESTIGATE = "investigate"
    ESCALATE = "escalate"
    CONTAIN = "contain"


class Stage(str, Enum):
    RECEIVED = "received"
    NORMALIZED = "normalized"
    DEDUPED = "deduped"
    SUPPRESSED = "suppressed"
    ENRICHED_STATIC = "enriched_static"
    ENRICHED_LLM = "enriched_llm"
    CORRELATED = "correlated"
    PUBLISHED = "published"
    FAILED = "failed"


# --------------------------------------------------------------------------
# entities / observables
# --------------------------------------------------------------------------
class Observable(BaseModel):
    """An IOC or entity pulled out of an alert."""
    type: Literal["ip", "domain", "url", "sha256", "md5", "email", "user", "host", "process", "file", "registry"]
    value: str
    role: Literal["source", "destination", "subject", "object", "unknown"] = "unknown"
    internal: bool = False
    reputation: str | None = None          # local intel verdict
    reputation_source: str | None = None


class Asset(BaseModel):
    hostname: str | None = None
    ip: str | None = None
    owner: str | None = None
    criticality: Literal["low", "medium", "high", "crown_jewel"] = "medium"
    environment: Literal["prod", "staging", "dev", "unknown"] = "unknown"
    tags: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------
# the alert
# --------------------------------------------------------------------------
class NormalizedAlert(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:16])
    received_at: float = Field(default_factory=time.time)
    event_time: float = Field(default_factory=time.time)

    source: str                              # edr | siem | cloudtrail | ids | waf | identity
    vendor: str = "unknown"
    rule_id: str
    rule_name: str
    raw_severity: Severity = Severity.MEDIUM
    description: str = ""

    asset: Asset = Field(default_factory=Asset)
    user: str | None = None
    observables: list[Observable] = Field(default_factory=list)

    # attacker-influenced free text (command lines, user agents, file names).
    # Held separately so the enricher knows exactly what must be sandboxed
    # before it ever reaches a model.
    untrusted: dict[str, str] = Field(default_factory=dict)

    # structured, trustworthy telemetry
    fields: dict[str, Any] = Field(default_factory=dict)

    raw: dict[str, Any] = Field(default_factory=dict)

    @field_validator("rule_name", "description")
    @classmethod
    def _strip(cls, v: str) -> str:
        return v.strip()

    # ---- identity -------------------------------------------------------
    def fingerprint(self) -> str:
        """Stable identity for suppression: same rule, same actors, same shape.

        Deliberately excludes timestamps and free text so that a burst of the
        same detection collapses into one investigation.
        """
        parts = [
            self.source,
            self.rule_id,
            self.asset.hostname or "",
            self.user or "",
            ",".join(sorted(f"{o.type}:{o.value}" for o in self.observables if o.type in ("ip", "domain", "sha256"))),
        ]
        return hashlib.sha256("|".join(parts).encode()).hexdigest()[:32]

    def semantic_key(self) -> str:
        """Cache key for LLM triage: the *meaning* of the alert, minus the
        specific host/user, so the second machine hit by the same campaign is
        answered from cache."""
        parts = [
            self.source,
            self.rule_id,
            self.rule_name,
            self.raw_severity.value,
            json.dumps(sorted(self.fields.keys())),
            ",".join(sorted(o.type for o in self.observables)),
        ]
        return hashlib.sha256("|".join(parts).encode()).hexdigest()[:32]


# --------------------------------------------------------------------------
# LLM output contract
# --------------------------------------------------------------------------
class AttackTechnique(BaseModel):
    id: str                                   # Txxxx / Txxxx.yyy
    name: str
    tactic: str = ""

    @field_validator("id")
    @classmethod
    def _tid(cls, v: str) -> str:
        v = v.strip().upper()
        if not v.startswith("T"):
            raise ValueError("technique id must start with T")
        return v


class Triage(BaseModel):
    """Strictly validated LLM output. The model never returns anything that
    is executed; it returns a judgement that a human or playbook acts on."""
    verdict: Verdict
    severity: Severity
    disposition: Disposition
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str = Field(max_length=600)
    reasoning: str = Field(max_length=2000)
    attack: list[AttackTechnique] = Field(default_factory=list, max_length=6)
    next_steps: list[str] = Field(default_factory=list, max_length=6)
    questions: list[str] = Field(default_factory=list, max_length=4)
    abstained: bool = False

    @field_validator("next_steps", "questions")
    @classmethod
    def _clean(cls, v: list[str]) -> list[str]:
        return [s.strip() for s in v if s and s.strip()][:6]


class EnrichmentMeta(BaseModel):
    provider: str
    model: str
    cached: bool = False
    latency_ms: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    prompt_hash: str = ""
    attempts: int = 1
    repaired: bool = False
    error: str | None = None


class InjectionFinding(BaseModel):
    field: str
    pattern: str
    excerpt: str
    severity: Literal["low", "medium", "high"] = "medium"


class StaticContext(BaseModel):
    """Everything deterministic code knows before the LLM is consulted."""
    risk_score: int = 0
    score_factors: list[str] = Field(default_factory=list)
    duplicate_count: int = 1
    first_seen: float | None = None
    asset_criticality: str = "medium"
    bad_observables: list[str] = Field(default_factory=list)
    baseline_note: str = ""
    llm_eligible: bool = True
    gate_reason: str = ""


class EnrichedAlert(BaseModel):
    alert: NormalizedAlert
    static: StaticContext
    triage: Triage | None = None
    meta: EnrichmentMeta | None = None
    injection: list[InjectionFinding] = Field(default_factory=list)
    incident_id: str | None = None
    stage: Stage = Stage.RECEIVED
    published_at: float = Field(default_factory=time.time)

    @property
    def effective_severity(self) -> Severity:
        """LLM may raise or lower severity, but it can never silence an alert
        that deterministic scoring considers critical."""
        base = self.alert.raw_severity
        if self.triage is None:
            return base
        if self.static.risk_score >= 85 and self.triage.severity.rank < Severity.HIGH.rank:
            return Severity.HIGH
        return self.triage.severity


class Incident(BaseModel):
    id: str = Field(default_factory=lambda: "INC-" + uuid.uuid4().hex[:8].upper())
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)
    title: str = ""
    key: str = ""                 # correlation key
    severity: Severity = Severity.LOW
    alert_ids: list[str] = Field(default_factory=list)
    techniques: list[str] = Field(default_factory=list)
    entities: list[str] = Field(default_factory=list)
    status: Literal["open", "triaged", "closed"] = "open"
