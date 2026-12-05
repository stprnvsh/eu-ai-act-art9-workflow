"""Data model for one Article 9 risk management cycle of one AI system.

Article 9(2) calls risk management "a continuous iterative process", so the unit of
work is a cycle: opened by a trigger, filled in by the risk team, signed off once,
then locked. The next trigger opens a new cycle that supersedes it.

Nothing is deleted. A wrong risk is retired, a test plan is withdrawn, a result is
voided, each with a reason the signer has to acknowledge.
"""

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import StrEnum
from math import sqrt
from statistics import NormalDist

from .audit import canonical


class State(StrEnum):
    DRAFT = "draft"
    SUBMITTED = "submitted"
    CHANGES_REQUESTED = "changes_requested"
    APPROVED = "approved"
    SUPERSEDED = "superseded"
    ABANDONED = "abandoned"  # closed without sign-off, with a reason: opened by mistake or overtaken by events


EDITABLE = {State.DRAFT, State.CHANGES_REQUESTED}
OPEN = {State.DRAFT, State.SUBMITTED, State.CHANGES_REQUESTED}


class Trigger(StrEnum):
    INITIAL = "initial"
    SUBSTANTIAL_MODIFICATION = "substantial_modification"  # Art. 3(23)
    POST_MARKET_SIGNAL = "post_market_signal"  # 9(2)(c), Art. 72
    PERIODIC_REVIEW = "periodic_review"  # 9(2) "regular systematic review and updating"


class Context(StrEnum):
    INTENDED_USE = "intended_use"  # 9(2)(a)
    FORESEEABLE_MISUSE = "foreseeable_misuse"  # 9(2)(b), Art. 3(13)
    POST_MARKET = "post_market"  # 9(2)(c)


class Harm(StrEnum):
    HEALTH = "health"
    SAFETY = "safety"
    FUNDAMENTAL_RIGHTS = "fundamental_rights"


class MeasureKind(StrEnum):
    DESIGN = "design"  # 9(5)(a): eliminate or reduce through design and development
    MITIGATION = "mitigation"  # 9(5)(b): mitigation and control for what cannot be eliminated
    DEPLOYER_INFORMATION = "deployer_information"  # 9(5)(c), Art. 13


class Comparator(StrEnum):
    GTE = ">="
    LTE = "<="


class MetricKind(StrEnum):
    PROPORTION = "proportion"  # successes out of trials: the server computes the bound
    ESTIMATE = "estimate"  # any other metric: the pipeline reports the estimate and its bound


class RetireBasis(StrEnum):
    ENTERED_IN_ERROR = "entered_in_error"
    DUPLICATE = "duplicate"
    OUTSIDE_9_3 = "outside_9_3"  # not reasonably mitigable by design or technical information: tell deployers


class Setting(StrEnum):
    LAB = "lab"
    REAL_WORLD = "real_world"  # 9(7), Article 60


class Role(StrEnum):
    ADMIN = "admin"  # manages who belongs to the organisation and in which role; no risk work
    PREPARER = "preparer"
    RISK_OWNER = "risk_owner"  # sets acceptance criteria and signs off
    AUDITOR = "auditor"  # reads everything, changes nothing


@dataclass
class Member:
    """A person in the organisation. user_id is the identity provider's stable subject, never a name or e-mail."""

    user_id: str
    name: str
    role: Role
    active: bool = True


@dataclass(frozen=True)
class RiskPolicy:
    """The tenant's risk acceptance criteria. Each cycle keeps the criteria it opened with."""

    acceptable_score: int = 6  # likelihood x severity, each on 1..5 (Art. 3(2): probability and severity)
    review_interval_days: int = 365
    min_confidence: float = 0.9  # 9(8): a test plan's confidence may not be lower, so a bound means something


@dataclass
class AISystem:
    id: str
    tenant_id: str
    name: str
    intended_purpose: str


@dataclass
class Risk:
    id: str
    title: str
    harms: list[Harm]
    context: Context
    likelihood: int
    severity: int
    affects_vulnerable: bool = False
    source_ref: str | None = None  # the post-market record a 9(2)(c) risk comes from
    design_infeasible_reason: str | None = None  # 9(5)(a): why design cannot address it, when no design measure does
    residual_likelihood: int | None = None
    residual_severity: int | None = None
    residual_justification: str | None = None
    retired_reason: str | None = None
    retired_basis: RetireBasis | None = None

    @property
    def active(self) -> bool:
        return self.retired_reason is None

    @property
    def score(self) -> int:
        return self.likelihood * self.severity

    @property
    def residual_score(self) -> int | None:
        if self.residual_likelihood is None or self.residual_severity is None:
            return None
        return self.residual_likelihood * self.residual_severity


@dataclass
class Measure:
    id: str
    kind: MeasureKind
    description: str
    risk_ids: list[str]
    evidence_uri: str | None = None
    withdrawn_reason: str | None = None  # added by mistake or dropped; the signer acknowledges it

    @property
    def active(self) -> bool:
        return self.withdrawn_reason is None


@dataclass
class TestPlan:
    """A metric and a probabilistic threshold fixed before any result exists (9(8))."""

    id: str
    measure_id: str
    metric: str
    metric_kind: MetricKind
    comparator: Comparator
    threshold: float
    confidence: float
    setting: Setting
    art60_ref: str | None
    defined_by: str
    defined_at: datetime
    withdrawn_reason: str | None = None


def wilson_bound(successes: int, trials: int, confidence: float, comparator: Comparator) -> float:
    """One-sided Wilson score bound: the lower bound for 'at least', the upper bound for 'at most'."""
    z = NormalDist().inv_cdf(confidence)
    p = successes / trials
    denom = 1 + z * z / trials
    centre = (p + z * z / (2 * trials)) / denom
    half = z * sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials)) / denom
    return centre - half if comparator == Comparator.GTE else centre + half


@dataclass
class TestResult:
    id: str
    plan_id: str
    estimate: float
    bound: float  # one-sided bound at the plan's confidence
    sample_size: int
    run_ref: str
    recorded_at: datetime
    voided_reason: str | None = None

    def passes(self, plan: TestPlan) -> bool:
        """The bound has to meet the threshold, not the point estimate: that is what makes it probabilistic."""
        if plan.comparator == Comparator.GTE:
            return self.bound >= plan.threshold
        return self.bound <= plan.threshold


@dataclass
class VulnerableGroups:
    affects_minors: bool
    other_groups: list[str]
    rationale: str


@dataclass
class SignOff:
    decision: str
    by: str
    rationale: str
    reviewed_hash: str
    acknowledged: list[str]
    attestations: list[str]  # the judgement-only parts of Article 9 the signer attests to
    conditions: str | None  # conditions attached to accepting the residual risk, e.g. "quarterly fairness audit"
    at: datetime


@dataclass
class Release:
    id: str
    system_id: str
    cycle_id: str
    version: str
    released_by: str
    released_at: datetime


@dataclass
class Cycle:
    id: str
    tenant_id: str
    system_id: str
    trigger: Trigger
    trigger_ref: str | None
    catalog_version: str  # which wording of Article 9 the cycle is checked against
    intended_purpose: str  # the purpose the risks were identified against (Art. 3(12))
    system_version: str  # the version assessed; only this version can be released on this cycle
    policy: RiskPolicy  # the acceptance criteria, fixed when the cycle opened
    created_by: str
    state: State = State.DRAFT
    submitted_by: str | None = None
    approved_at: datetime | None = None
    review_due: datetime | None = None
    abandoned_reason: str | None = None
    vulnerable: VulnerableGroups | None = None
    risks: dict[str, Risk] = field(default_factory=dict)
    measures: dict[str, Measure] = field(default_factory=dict)
    plans: dict[str, TestPlan] = field(default_factory=dict)
    results: dict[str, TestResult] = field(default_factory=dict)
    signoffs: list[SignOff] = field(default_factory=list)

    def active_risks(self) -> list[Risk]:
        return [r for r in self.risks.values() if r.active]

    def active_measures(self) -> list[Measure]:
        return [m for m in self.measures.values() if m.active]

    def latest_result(self, plan_id: str) -> TestResult | None:
        found = [r for r in self.results.values() if r.plan_id == plan_id and r.voided_reason is None]
        return max(found, key=lambda r: r.recorded_at) if found else None

    def attention_items(self) -> list[dict]:
        """Everything a signer must explicitly acknowledge before accepting: nothing is waved through."""
        items = []
        for r in self.risks.values():
            if not r.active:
                items.append({"id": r.id, "kind": f"retired_risk:{r.retired_basis}", "reason": r.retired_reason})
                continue
            if r.residual_score is not None and r.residual_score > self.policy.acceptable_score:
                items.append({"id": r.id, "kind": "residual_above_acceptable", "reason": r.residual_justification})
            if r.design_infeasible_reason:
                items.append({"id": r.id, "kind": "no_design_measure", "reason": r.design_infeasible_reason})
        for m in self.measures.values():
            if not m.active:
                items.append({"id": m.id, "kind": "withdrawn_measure", "reason": m.withdrawn_reason})
        for p in self.plans.values():
            if p.withdrawn_reason is not None:
                items.append({"id": p.id, "kind": "withdrawn_test", "reason": p.withdrawn_reason})
        for t in self.results.values():
            if t.voided_reason is not None:
                items.append({"id": t.id, "kind": "voided_result", "reason": t.voided_reason})
        return items

    def overall_residual(self) -> dict:
        """9(5) asks for each hazard and for the overall residual risk; this is the overview the signer judges."""
        scored = [r for r in self.active_risks() if r.residual_score is not None]
        return {
            "acceptable_score": self.policy.acceptable_score,
            "risks": len(self.active_risks()),
            "max_residual_score": max((r.residual_score for r in scored), default=None),
            "above_acceptable": [r.id for r in scored if r.residual_score > self.policy.acceptable_score],
        }

    def content_hash(self) -> str:
        """Hash of everything a signer judges. Sign-off must name it, so they approve exactly what they read."""
        content = {
            "cycle_id": self.id,
            "system_id": self.system_id,
            "trigger": self.trigger,
            "trigger_ref": self.trigger_ref,
            "catalog_version": self.catalog_version,
            "intended_purpose": self.intended_purpose,
            "system_version": self.system_version,
            "policy": asdict(self.policy),
            "vulnerable": asdict(self.vulnerable) if self.vulnerable else None,
            "risks": {k: asdict(v) for k, v in self.risks.items()},
            "measures": {k: asdict(v) for k, v in self.measures.items()},
            "plans": {k: asdict(v) for k, v in self.plans.items()},
            "results": {k: asdict(v) for k, v in self.results.items()},
        }
        return hashlib.sha256(canonical(content).encode()).hexdigest()
