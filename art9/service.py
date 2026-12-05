"""Tenant-scoped operations. Every write goes through here and lands in the audit trail.

The in-memory store stands in for PostgreSQL. schema.sql has the same tables with
forced row-level security and triggers, so the rules do not rest on this code alone.
"""

import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Callable

from . import clauses
from .audit import AuditLog, first_broken
from .model import (
    OPEN,
    AISystem,
    Comparator,
    Context,
    Cycle,
    Harm,
    Measure,
    MeasureKind,
    MetricKind,
    RetireBasis,
    Risk,
    RiskPolicy,
    Setting,
    State,
    TestPlan,
    TestResult,
    Trigger,
    VulnerableGroups,
    wilson_bound,
)
from .workflow import Forbidden, Invalid, Locked, WorkflowError, gaps, recall, require_editable, sign_off, submit


class NotFound(Exception):
    """Also raised for another tenant's ids, so their existence does not leak."""


@dataclass(frozen=True)
class Ctx:
    tenant: str
    user: str
    role: str  # preparer | risk_owner | auditor


@dataclass
class Release:
    id: str
    system_id: str
    cycle_id: str
    version: str
    released_by: str
    released_at: datetime


@dataclass
class TenantData:
    policy: RiskPolicy = field(default_factory=RiskPolicy)
    systems: dict[str, AISystem] = field(default_factory=dict)
    cycles: dict[str, Cycle] = field(default_factory=dict)
    releases: list[Release] = field(default_factory=list)
    audit: AuditLog = field(default_factory=AuditLog)


RISK_FIELDS = {"title", "harms", "context", "likelihood", "severity", "affects_vulnerable", "source_ref", "design_infeasible_reason"}


class Service:
    def __init__(self, clock: Callable[[], datetime] = lambda: datetime.now(UTC)):
        self._tenants: dict[str, TenantData] = {}
        self.clock = clock

    # --- plumbing ---------------------------------------------------------
    def _t(self, ctx: Ctx) -> TenantData:
        return self._tenants.setdefault(ctx.tenant, TenantData())

    @staticmethod
    def _id(prefix: str) -> str:
        # random, so ids reveal nothing about other tenants' activity
        return f"{prefix}-{uuid.uuid4().hex[:10]}"

    @staticmethod
    def _write_guard(ctx: Ctx) -> None:
        if ctx.role == "auditor":
            raise Forbidden("auditors have read-only access")

    def _log(self, ctx: Ctx, action: str, entity: str, entity_id: str, payload: dict) -> None:
        self._t(ctx).audit.append(
            at=self.clock().isoformat(), actor=ctx.user, action=action, entity=entity, entity_id=entity_id, payload=payload
        )

    def system(self, ctx: Ctx, system_id: str) -> AISystem:
        s = self._t(ctx).systems.get(system_id)
        if s is None:
            raise NotFound(system_id)
        return s

    def cycle(self, ctx: Ctx, cycle_id: str) -> Cycle:
        c = self._t(ctx).cycles.get(cycle_id)
        if c is None:
            raise NotFound(cycle_id)
        return c

    def gaps(self, ctx: Ctx, cycle_id: str):
        c = self.cycle(ctx, cycle_id)
        return gaps(c, self.system(ctx, c.system_id).intended_purpose)

    def _editable(self, ctx: Ctx, cycle_id: str) -> Cycle:
        self._write_guard(ctx)
        c = self.cycle(ctx, cycle_id)
        require_editable(c)
        return c

    @staticmethod
    def _get(items: dict, key: str):
        if key not in items:
            raise NotFound(key)
        return items[key]

    @staticmethod
    def _reason(reason: str, what: str) -> str:
        if not reason or not reason.strip():
            raise Invalid(f"{what} needs a reason")
        return reason

    # --- policy -------------------------------------------------------------
    def set_policy(self, ctx: Ctx, acceptable_score: int, review_interval_days: int) -> RiskPolicy:
        """Acceptance criteria are a risk owner's decision. Open cycles keep the criteria they started with."""
        if ctx.role != "risk_owner":
            raise Forbidden("only a risk owner can set the acceptance criteria")
        t = self._t(ctx)
        t.policy = RiskPolicy(acceptable_score, review_interval_days)
        self._log(ctx, "set", "policy", ctx.tenant, asdict(t.policy))
        return t.policy

    # --- systems and cycles -----------------------------------------------
    def create_system(self, ctx: Ctx, name: str, intended_purpose: str) -> AISystem:
        self._write_guard(ctx)
        s = AISystem(self._id("sys"), ctx.tenant, name, intended_purpose)
        self._t(ctx).systems[s.id] = s
        self._log(ctx, "create", "system", s.id, asdict(s))
        return s

    def set_intended_purpose(self, ctx: Ctx, system_id: str, intended_purpose: str, reason: str) -> AISystem:
        """A new purpose makes existing assessments stale (Art. 3(23)): status and gaps both say so."""
        self._write_guard(ctx)
        s = self.system(ctx, system_id)
        self._reason(reason, "changing the intended purpose")
        old, s.intended_purpose = s.intended_purpose, intended_purpose
        self._log(ctx, "set_purpose", "system", s.id, {"from": old, "to": intended_purpose, "reason": reason})
        return s

    def open_cycle(self, ctx: Ctx, system_id: str, trigger: Trigger, trigger_ref: str | None, system_version: str) -> Cycle:
        self._write_guard(ctx)
        t = self._t(ctx)
        s = self.system(ctx, system_id)
        if trigger == Trigger.POST_MARKET_SIGNAL and not trigger_ref:
            raise Invalid("a post-market cycle must reference the monitoring record that triggered it")
        busy = [c.id for c in t.cycles.values() if c.system_id == system_id and c.state in OPEN]
        if busy:
            raise Locked(f"system {system_id} already has an open cycle {busy[0]}; add to it or finish it first")
        c = Cycle(
            self._id("cyc"), ctx.tenant, system_id, trigger, trigger_ref,
            clauses.CATALOG_VERSION, s.intended_purpose, system_version, t.policy, ctx.user,
        )
        t.cycles[c.id] = c
        self._log(ctx, "open", "cycle", c.id, {
            "cycle_id": c.id, "system_id": system_id, "trigger": trigger, "trigger_ref": trigger_ref,
            "intended_purpose": s.intended_purpose, "system_version": system_version, "policy": asdict(t.policy),
        })
        return c

    # --- risks --------------------------------------------------------------
    @staticmethod
    def _check_risk(r: Risk) -> None:
        if r.context == Context.POST_MARKET and not r.source_ref:
            raise Invalid("a post-market risk must cite the monitoring record it comes from")

    def add_risk(self, ctx: Ctx, cycle_id: str, **fields) -> Risk:
        c = self._editable(ctx, cycle_id)
        fields["harms"] = [Harm(h) for h in fields["harms"]]
        fields["context"] = Context(fields["context"])
        r = Risk(self._id("risk"), **fields)
        self._check_risk(r)
        c.risks[r.id] = r
        self._log(ctx, "create", "risk", r.id, {"cycle_id": c.id, **asdict(r)})
        return r

    def update_risk(self, ctx: Ctx, cycle_id: str, risk_id: str, changes: dict) -> Risk:
        """Fix a mistake. A changed likelihood or severity clears the residual estimate, which was made against the old one."""
        c = self._editable(ctx, cycle_id)
        r = self._get(c.risks, risk_id)
        unknown = set(changes) - RISK_FIELDS
        if unknown:
            raise Invalid(f"cannot change {sorted(unknown)}")
        if not r.active:
            raise Invalid(f"risk {risk_id} is retired")
        before = asdict(r)
        if "harms" in changes:
            changes["harms"] = [Harm(h) for h in changes["harms"]]
        if "context" in changes:
            changes["context"] = Context(changes["context"])
        for k, v in changes.items():
            setattr(r, k, v)
        self._check_risk(r)
        if r.likelihood != before["likelihood"] or r.severity != before["severity"]:
            r.residual_likelihood = r.residual_severity = r.residual_justification = None
        self._log(ctx, "update", "risk", r.id, {"cycle_id": c.id, "before": before, "after": asdict(r)})
        return r

    def retire_risk(self, ctx: Ctx, cycle_id: str, risk_id: str, reason: str, basis: str) -> Risk:
        """Nothing is deleted: a wrong, duplicate or out-of-scope (9(3)) risk is retired, and the signer sees why."""
        c = self._editable(ctx, cycle_id)
        r = self._get(c.risks, risk_id)
        r.retired_reason = self._reason(reason, "retiring a risk")
        r.retired_basis = RetireBasis(basis)
        self._log(ctx, "retire", "risk", r.id, {"cycle_id": c.id, "reason": reason, "basis": r.retired_basis})
        return r

    def set_residual(self, ctx: Ctx, cycle_id: str, risk_id: str, likelihood: int, severity: int, justification: str | None) -> Risk:
        c = self._editable(ctx, cycle_id)
        r = self._get(c.risks, risk_id)
        if likelihood * severity > r.score:
            raise Invalid("residual risk cannot exceed the inherent risk; if a measure creates a new risk, record it as its own risk (9(4))")
        r.residual_likelihood, r.residual_severity, r.residual_justification = likelihood, severity, justification
        self._log(ctx, "residual", "risk", r.id, {"cycle_id": c.id, "likelihood": likelihood, "severity": severity, "justification": justification})
        return r

    # --- measures -----------------------------------------------------------
    @staticmethod
    def _check_links(c: Cycle, risk_ids: list[str]) -> None:
        unknown = [rid for rid in risk_ids if rid not in c.risks]
        if unknown:
            raise Invalid(f"risks not in this cycle: {unknown}")

    def add_measure(self, ctx: Ctx, cycle_id: str, kind: str, description: str, risk_ids: list[str]) -> Measure:
        c = self._editable(ctx, cycle_id)
        self._check_links(c, risk_ids)
        m = Measure(self._id("msr"), MeasureKind(kind), description, list(risk_ids))
        c.measures[m.id] = m
        self._log(ctx, "create", "measure", m.id, {"cycle_id": c.id, **asdict(m)})
        return m

    def relink_measure(self, ctx: Ctx, cycle_id: str, measure_id: str, risk_ids: list[str]) -> Measure:
        c = self._editable(ctx, cycle_id)
        m = self._get(c.measures, measure_id)
        self._check_links(c, risk_ids)
        before, m.risk_ids = m.risk_ids, list(risk_ids)
        self._log(ctx, "relink", "measure", m.id, {"cycle_id": c.id, "from": before, "to": m.risk_ids})
        return m

    def record_evidence(self, ctx: Ctx, cycle_id: str, measure_id: str, evidence_uri: str) -> Measure:
        c = self._editable(ctx, cycle_id)
        m = self._get(c.measures, measure_id)
        m.evidence_uri = evidence_uri
        self._log(ctx, "evidence", "measure", m.id, {"cycle_id": c.id, "evidence_uri": evidence_uri})
        return m

    def assess_vulnerable(self, ctx: Ctx, cycle_id: str, affects_minors: bool, other_groups: list[str], rationale: str) -> VulnerableGroups:
        c = self._editable(ctx, cycle_id)
        c.vulnerable = VulnerableGroups(affects_minors, list(other_groups), rationale)
        self._log(ctx, "assess_vulnerable", "cycle", c.id, {"cycle_id": c.id, **asdict(c.vulnerable)})
        return c.vulnerable

    # --- testing: metrics and thresholds are fixed before results (9(8)) ----
    def define_test(
        self, ctx: Ctx, cycle_id: str, measure_id: str, metric: str, metric_kind: str, comparator: str,
        threshold: float, confidence: float, setting: str = "lab", art60_ref: str | None = None,
    ) -> TestPlan:
        c = self._editable(ctx, cycle_id)
        self._get(c.measures, measure_id)
        setting = Setting(setting)
        if setting == Setting.REAL_WORLD and not art60_ref:
            raise Invalid("a test in real-world conditions must cite its Article 60 plan (9(7))")
        p = TestPlan(
            self._id("tp"), measure_id, metric, MetricKind(metric_kind), Comparator(comparator), threshold,
            confidence, setting, art60_ref, ctx.user, self.clock(),
        )
        c.plans[p.id] = p
        self._log(ctx, "define", "test_plan", p.id, {"cycle_id": c.id, **asdict(p)})
        return p

    def record_result(
        self, ctx: Ctx, cycle_id: str, plan_id: str, run_ref: str, *, successes: int | None = None,
        trials: int | None = None, estimate: float | None = None, bound: float | None = None, sample_size: int | None = None,
    ) -> TestResult:
        c = self._editable(ctx, cycle_id)
        p = self._get(c.plans, plan_id)
        if p.withdrawn_reason is not None:
            raise Invalid(f"test plan {plan_id} was withdrawn")
        if p.metric_kind == MetricKind.PROPORTION:
            if successes is None or not trials or not 0 <= successes <= trials:
                raise Invalid("a proportion needs successes and trials, with 0 <= successes <= trials and trials > 0")
            estimate, sample_size = successes / trials, trials
            bound = wilson_bound(successes, trials, p.confidence, p.comparator)
        else:
            if estimate is None or bound is None or not sample_size or sample_size < 1:
                raise Invalid(f"this metric needs estimate, bound at {p.confidence:.0%} and sample_size")
            conservative = bound <= estimate if p.comparator == Comparator.GTE else bound >= estimate
            if not conservative:
                raise Invalid("the bound must sit on the cautious side of the estimate: below it for >=, above it for <=")
        res = TestResult(self._id("tr"), plan_id, estimate, bound, sample_size, run_ref, self.clock())
        c.results[res.id] = res
        self._log(ctx, "record", "test_result", res.id, {"cycle_id": c.id, **asdict(res)})
        return res

    def withdraw_test(self, ctx: Ctx, cycle_id: str, plan_id: str, reason: str) -> TestPlan:
        """A missed threshold cannot be edited away: the plan is withdrawn with a reason the signer must acknowledge."""
        c = self._editable(ctx, cycle_id)
        p = self._get(c.plans, plan_id)
        p.withdrawn_reason = self._reason(reason, "withdrawing a test")
        self._log(ctx, "withdraw", "test_plan", p.id, {"cycle_id": c.id, "reason": reason})
        return p

    def void_result(self, ctx: Ctx, cycle_id: str, result_id: str, reason: str) -> TestResult:
        """A result recorded by mistake is voided, never removed; the signer must acknowledge it."""
        c = self._editable(ctx, cycle_id)
        r = self._get(c.results, result_id)
        r.voided_reason = self._reason(reason, "voiding a result")
        self._log(ctx, "void", "test_result", r.id, {"cycle_id": c.id, "reason": reason})
        return r

    # --- people steps -------------------------------------------------------
    def submit(self, ctx: Ctx, cycle_id: str) -> Cycle:
        self._write_guard(ctx)
        c = self.cycle(ctx, cycle_id)
        submit(c, ctx.user, self.system(ctx, c.system_id).intended_purpose)
        self._log(ctx, "submit", "cycle", c.id, {"cycle_id": c.id, "content_hash": c.content_hash()})
        return c

    def recall(self, ctx: Ctx, cycle_id: str, reason: str) -> Cycle:
        self._write_guard(ctx)
        c = self.cycle(ctx, cycle_id)
        recall(c, reason)
        self._log(ctx, "recall", "cycle", c.id, {"cycle_id": c.id, "reason": reason})
        return c

    def sign_off(
        self, ctx: Ctx, cycle_id: str, decision: str, rationale: str, reviewed_hash: str, acknowledged: list[str],
        attestations: list[str], conditions: str | None = None, review_within_days: int | None = None,
    ) -> Cycle:
        t = self._t(ctx)
        c = self.cycle(ctx, cycle_id)
        s = sign_off(
            c,
            actor=ctx.user,
            role=ctx.role,
            contributors=t.audit.contributors(c.id),
            decision=decision,
            rationale=rationale,
            reviewed_hash=reviewed_hash,
            acknowledged=acknowledged,
            attestations=attestations,
            current_purpose=self.system(ctx, c.system_id).intended_purpose,
            now=self.clock(),
            conditions=conditions,
            review_within_days=review_within_days,
        )
        self._log(ctx, "signoff", "cycle", c.id, {"cycle_id": c.id, **asdict(s)})
        if c.state == State.APPROVED:
            for other in t.cycles.values():
                if other.system_id == c.system_id and other.id != c.id and other.state == State.APPROVED:
                    other.state = State.SUPERSEDED
                    self._log(ctx, "supersede", "cycle", other.id, {"superseded_by": c.id})
        return c

    # --- lifecycle: review dates and the release gate (9(2), 9(8)) -----------
    def status(self, ctx: Ctx, system_id: str) -> dict:
        t = self._t(ctx)
        s = self.system(ctx, system_id)
        cycles = [c for c in t.cycles.values() if c.system_id == system_id]
        approved = next((c for c in cycles if c.state == State.APPROVED), None)
        open_ = next((c for c in cycles if c.state in OPEN), None)
        blockers = []
        if approved is None:
            blockers.append("no approved risk management cycle")
        else:
            if approved.intended_purpose != s.intended_purpose:
                blockers.append("intended purpose changed since the approved cycle: re-assess (Art. 3(23))")
            if approved.catalog_version != clauses.CATALOG_VERSION:
                blockers.append("approved against an older Article 9 catalogue")
            if self.clock() > approved.review_due:
                blockers.append(f"review was due {approved.review_due.date().isoformat()} (9(2))")
        return {
            "system_id": s.id,
            "approved_cycle": approved.id if approved else None,
            "approved_version": approved.system_version if approved else None,
            "review_due": approved.review_due if approved else None,
            "open_cycle": open_.id if open_ else None,
            "release_ready": not blockers,
            "blockers": blockers,
        }

    def release(self, ctx: Ctx, system_id: str, version: str) -> Release:
        """Placing on the market needs a current approved cycle, so its tests ran before release (9(8))."""
        self._write_guard(ctx)
        st = self.status(ctx, system_id)
        if not st["release_ready"]:
            raise Locked(f"system {system_id} cannot be released: {st['blockers']}")
        if version != st["approved_version"]:
            raise Locked(f"the approved cycle assessed version {st['approved_version']}, not {version}")
        r = Release(self._id("rel"), system_id, st["approved_cycle"], version, ctx.user, self.clock())
        self._t(ctx).releases.append(r)
        self._log(ctx, "release", "system", system_id, asdict(r))
        return r

    def record(self, ctx: Ctx, cycle_id: str) -> dict:
        """The trail behind one cycle, for the Annex IV point 5 description of the risk management system."""
        c = self.cycle(ctx, cycle_id)
        events = [e for e in self._t(ctx).audit.events if e.payload.get("cycle_id") == c.id or e.entity_id == c.id]
        return {"cycle_id": c.id, "content_hash": c.content_hash(), "events": events, "audit": self.verify_audit(ctx)}

    # --- audit --------------------------------------------------------------
    def audit_events(self, ctx: Ctx):
        return self._t(ctx).audit.events

    def verify_audit(self, ctx: Ctx) -> dict:
        events = self._t(ctx).audit.events
        broken = first_broken(events)
        return {"events": len(events), "intact": broken is None, "first_broken_seq": broken}
