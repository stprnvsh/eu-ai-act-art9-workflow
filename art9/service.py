"""Tenant-scoped operations. Every write goes through here and lands in the audit trail.

Each public call runs in one unit of work for one tenant (see store.py): writes of a
tenant are serialized, a failed write leaves nothing behind, and a read sees one
consistent state. Calls made inside a unit join it, so an operation and the view of its
result can share one transaction (Service.unit). Results leave the unit as copies.

Who someone is comes from a verified token (auth.py); what they may do comes from the
organisation's membership, checked again inside every unit, so a deactivation or a role
change takes effect on the next request.
"""

import copy
import functools
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass, fields, replace
from datetime import UTC, datetime
from typing import Callable

from . import clauses
from .audit import first_broken
from .model import (
    OPEN,
    AISystem,
    Comparator,
    Context,
    Cycle,
    Harm,
    Measure,
    MeasureKind,
    Member,
    MetricKind,
    Release,
    RetireBasis,
    Risk,
    RiskPolicy,
    Role,
    Setting,
    State,
    TestPlan,
    TestResult,
    Trigger,
    VulnerableGroups,
    wilson_bound,
)
from .store import MemoryStore
from .workflow import (
    Forbidden, Invalid, Locked, WorkflowError, abandon, gaps, recall, require_editable, sign_off, submit,
)


class NotFound(Exception):
    """Also raised for another tenant's ids, so their existence does not leak."""


class AlreadyClosed(WorkflowError):
    """Retired, withdrawn and voided are final: doing it again would overwrite what the signer acknowledges."""


@dataclass(frozen=True)
class Ctx:
    tenant: str
    user: str  # the identity provider's stable subject
    role: str  # from the organisation's membership, never from the request


@dataclass
class _Unit:
    tenant: str
    write: bool
    session: object


_active: ContextVar[_Unit | None] = ContextVar("art9_unit", default=None)


def in_unit(write: bool):
    """Run the method in the caller's unit of work, or in a new one that it returns a copy from."""

    def deco(fn):
        @functools.wraps(fn)
        def inner(self, ctx, *args, **kwargs):
            u = _active.get()
            if u is not None:
                if u.tenant != ctx.tenant:
                    raise RuntimeError("a unit of work serves one tenant")
                if write and not u.write:
                    raise RuntimeError(f"{fn.__name__} writes inside a read-only unit")
                return fn(self, ctx, *args, **kwargs)
            with self.unit(ctx, write):
                return copy.deepcopy(fn(self, ctx, *args, **kwargs))

        return inner

    return deco


RISK_FIELDS = {"title", "harms", "context", "likelihood", "severity", "affects_vulnerable", "source_ref", "design_infeasible_reason"}
NOT_NULL = {"title", "harms", "context", "likelihood", "severity", "affects_vulnerable"}
WRITERS = {Role.PREPARER, Role.RISK_OWNER}


class Service:
    def __init__(self, clock: Callable[[], datetime] = lambda: datetime.now(UTC), store=None):
        self.clock = clock
        self.store = store or MemoryStore()

    # --- units of work and access ----------------------------------------------
    @contextmanager
    def unit(self, ctx: Ctx, write: bool):
        """One transaction for one tenant. Membership is checked inside it, so access cannot change mid-request."""
        if _active.get() is not None:
            raise RuntimeError("units of work do not nest")
        with self.store.session(ctx.tenant, write) as s:
            token = _active.set(_Unit(ctx.tenant, write, s))
            try:
                m = s.member(ctx.user)
                if m is None or not m.active or m.role != ctx.role:
                    raise Forbidden("your access has changed; sign in again")
                yield s
            finally:
                _active.reset(token)

    def who(self, tenant: str, user_id: str) -> Ctx:
        """The verified token says who someone is; membership says in which role, and whether they still belong."""
        with self.store.session(tenant, write=False) as s:
            m = s.member(user_id)
        if m is None:
            raise Forbidden("not a member of this organisation")
        return Ctx(tenant, user_id, m.role)  # a deactivated member is refused inside the unit, like every request

    def provision(self, tenant: str, user_id: str, name: str, role: str) -> Member:
        """Onboarding or directory sync (SCIM) adds a person. Not on the public API: it needs no admin yet."""
        with self.store.session(tenant, write=True) as s:
            before = s.member(user_id)
            m = Member(user_id, name, Role(role), True)
            s.put_member(m)
            s.audit.append(at=self._now(), actor="provisioning", action="set_member", entity="member", entity_id=user_id,
                           payload={"before": asdict(before) if before else None, "after": asdict(m)})
            return copy.deepcopy(m)

    # --- plumbing ---------------------------------------------------------
    def _t(self, ctx: Ctx):
        u = _active.get()
        if u is None or u.tenant != ctx.tenant:
            raise RuntimeError("no unit of work for this tenant")
        return u.session

    def _now(self) -> str:
        return self.clock().astimezone(UTC).isoformat()

    @staticmethod
    def _id(prefix: str) -> str:
        # random, so ids reveal nothing about other tenants' activity
        return f"{prefix}-{uuid.uuid4().hex[:10]}"

    @staticmethod
    def _write_guard(ctx: Ctx) -> None:
        if ctx.role not in WRITERS:
            raise Forbidden(f"{ctx.role} cannot change risk work")

    def _log(self, ctx: Ctx, action: str, entity: str, entity_id: str, payload: dict) -> None:
        self._t(ctx).audit.append(at=self._now(), actor=ctx.user, action=action, entity=entity, entity_id=entity_id, payload=payload)

    @in_unit(write=False)
    def system(self, ctx: Ctx, system_id: str) -> AISystem:
        s = self._t(ctx).system(system_id)
        if s is None:
            raise NotFound(system_id)
        return s

    @in_unit(write=False)
    def cycle(self, ctx: Ctx, cycle_id: str) -> Cycle:
        c = self._t(ctx).cycle(cycle_id)
        if c is None:
            raise NotFound(cycle_id)
        return c

    @in_unit(write=False)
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

    # --- people -------------------------------------------------------------
    @in_unit(write=False)
    def members(self, ctx: Ctx) -> list[Member]:
        if ctx.role not in (Role.ADMIN, Role.AUDITOR):
            raise Forbidden("only admins and auditors see the member list")
        return self._t(ctx).members()

    @in_unit(write=True)
    def put_member(self, ctx: Ctx, user_id: str, name: str, role: str, active: bool) -> Member:
        """Join, leave, change role. Takes effect on the person's next request; their past work stays theirs."""
        if ctx.role != Role.ADMIN:
            raise Forbidden("only an admin manages who belongs to the organisation")
        if user_id == ctx.user:
            raise Forbidden("another admin must change your own access")  # also keeps at least one admin
        t = self._t(ctx)
        before = t.member(user_id)
        m = Member(user_id, name, Role(role), active)
        t.put_member(m)
        self._log(ctx, "set_member", "member", user_id, {"before": asdict(before) if before else None, "after": asdict(m)})
        return m

    # --- policy -------------------------------------------------------------
    @in_unit(write=True)
    def set_policy(self, ctx: Ctx, acceptable_score: int, review_interval_days: int, min_confidence: float = 0.9) -> RiskPolicy:
        """Acceptance criteria are a risk owner's decision. Open cycles keep the criteria they started with."""
        if ctx.role != "risk_owner":
            raise Forbidden("only a risk owner can set the acceptance criteria")
        t = self._t(ctx)
        t.policy = RiskPolicy(acceptable_score, review_interval_days, min_confidence)
        self._log(ctx, "set", "policy", ctx.tenant, asdict(t.policy))
        return t.policy

    # --- systems and cycles -----------------------------------------------
    @in_unit(write=True)
    def create_system(self, ctx: Ctx, name: str, intended_purpose: str) -> AISystem:
        self._write_guard(ctx)
        s = AISystem(self._id("sys"), ctx.tenant, name, intended_purpose)
        self._t(ctx).add_system(s)
        self._log(ctx, "create", "system", s.id, asdict(s))
        return s

    @in_unit(write=True)
    def set_intended_purpose(self, ctx: Ctx, system_id: str, intended_purpose: str, reason: str) -> AISystem:
        """A new purpose makes existing assessments stale (Art. 3(23)): status and gaps both say so."""
        self._write_guard(ctx)
        s = self.system(ctx, system_id)
        self._reason(reason, "changing the intended purpose")
        old, s.intended_purpose = s.intended_purpose, intended_purpose
        self._log(ctx, "set_purpose", "system", s.id, {"from": old, "to": intended_purpose, "reason": reason})
        return s

    @in_unit(write=True)
    def open_cycle(self, ctx: Ctx, system_id: str, trigger: Trigger, trigger_ref: str | None, system_version: str) -> Cycle:
        self._write_guard(ctx)
        t = self._t(ctx)
        s = self.system(ctx, system_id)
        if trigger == Trigger.POST_MARKET_SIGNAL and not trigger_ref:
            raise Invalid("a post-market cycle must reference the monitoring record that triggered it")
        busy = [c.id for c in t.cycles_of(system_id) if c.state in OPEN]
        if busy:
            raise Locked(f"system {system_id} already has an open cycle {busy[0]}; add to it, finish it or abandon it first")
        c = Cycle(
            self._id("cyc"), ctx.tenant, system_id, trigger, trigger_ref,
            clauses.CATALOG_VERSION, s.intended_purpose, system_version, t.policy, ctx.user,
        )
        t.add_cycle(c)
        self._log(ctx, "open", "cycle", c.id, {
            "cycle_id": c.id, "system_id": system_id, "trigger": trigger, "trigger_ref": trigger_ref,
            "intended_purpose": s.intended_purpose, "system_version": system_version, "policy": asdict(t.policy),
        })
        return c

    @in_unit(write=True)
    def abandon_cycle(self, ctx: Ctx, cycle_id: str, reason: str) -> Cycle:
        """A cycle opened by mistake, or overtaken (say, by a new intended purpose), is closed on record, not deleted."""
        self._write_guard(ctx)
        c = self.cycle(ctx, cycle_id)
        abandon(c, reason)
        self._log(ctx, "abandon", "cycle", c.id, {"cycle_id": c.id, "reason": reason})
        return c

    # --- risks --------------------------------------------------------------
    @staticmethod
    def _check_risk(r: Risk) -> None:
        if r.context == Context.POST_MARKET and not r.source_ref:
            raise Invalid("a post-market risk must cite the monitoring record it comes from")

    @in_unit(write=True)
    def add_risk(self, ctx: Ctx, cycle_id: str, **fields_) -> Risk:
        c = self._editable(ctx, cycle_id)
        fields_["harms"] = list(dict.fromkeys(Harm(h) for h in fields_["harms"]))
        fields_["context"] = Context(fields_["context"])
        r = Risk(self._id("risk"), **fields_)
        self._check_risk(r)
        c.risks[r.id] = r
        self._log(ctx, "create", "risk", r.id, {"cycle_id": c.id, **asdict(r)})
        return r

    @in_unit(write=True)
    def update_risk(self, ctx: Ctx, cycle_id: str, risk_id: str, changes: dict) -> Risk:
        """Fix a mistake. Checked on a copy, so a refused change leaves the risk as it was.
        A changed likelihood or severity clears the residual estimate, which was made against the old one."""
        c = self._editable(ctx, cycle_id)
        r = self._get(c.risks, risk_id)
        unknown = set(changes) - RISK_FIELDS
        if unknown:
            raise Invalid(f"cannot change {sorted(unknown)}")
        nulls = sorted(k for k in NOT_NULL & set(changes) if changes[k] is None)
        if nulls:
            raise Invalid(f"{nulls} cannot be empty")
        if not r.active:
            raise AlreadyClosed(f"risk {risk_id} is retired")
        changes = dict(changes)
        if "harms" in changes:
            changes["harms"] = list(dict.fromkeys(Harm(h) for h in changes["harms"]))
        if "context" in changes:
            changes["context"] = Context(changes["context"])
        after = replace(r, **changes)
        self._check_risk(after)
        if after.likelihood != r.likelihood or after.severity != r.severity:
            after.residual_likelihood = after.residual_severity = after.residual_justification = None
        before = asdict(r)
        for f in fields(Risk):
            setattr(r, f.name, getattr(after, f.name))
        self._log(ctx, "update", "risk", r.id, {"cycle_id": c.id, "before": before, "after": asdict(r)})
        return r

    @in_unit(write=True)
    def retire_risk(self, ctx: Ctx, cycle_id: str, risk_id: str, reason: str, basis: str) -> Risk:
        """Nothing is deleted: a wrong, duplicate or out-of-scope (9(3)) risk is retired, and the signer sees why."""
        c = self._editable(ctx, cycle_id)
        r = self._get(c.risks, risk_id)
        if not r.active:
            raise AlreadyClosed(f"risk {risk_id} is already retired ({r.retired_basis}); that basis stands")
        r.retired_reason = self._reason(reason, "retiring a risk")
        r.retired_basis = RetireBasis(basis)
        self._log(ctx, "retire", "risk", r.id, {"cycle_id": c.id, "reason": reason, "basis": r.retired_basis})
        return r

    @in_unit(write=True)
    def set_residual(self, ctx: Ctx, cycle_id: str, risk_id: str, likelihood: int, severity: int, justification: str | None) -> Risk:
        c = self._editable(ctx, cycle_id)
        r = self._get(c.risks, risk_id)
        if not r.active:
            raise AlreadyClosed(f"risk {risk_id} is retired; it has no residual to estimate")
        if likelihood * severity > r.score:
            raise Invalid("residual risk cannot exceed the inherent risk; if a measure creates a new risk, record it as its own risk (9(4))")
        r.residual_likelihood, r.residual_severity, r.residual_justification = likelihood, severity, justification
        self._log(ctx, "residual", "risk", r.id, {"cycle_id": c.id, "likelihood": likelihood, "severity": severity, "justification": justification})
        return r

    # --- measures -----------------------------------------------------------
    @staticmethod
    def _links(c: Cycle, risk_ids: list[str]) -> list[str]:
        unknown = [rid for rid in risk_ids if rid not in c.risks]
        if unknown:
            raise Invalid(f"risks not in this cycle: {unknown}")
        return sorted(set(risk_ids))

    def _live_measure(self, c: Cycle, measure_id: str) -> Measure:
        m = self._get(c.measures, measure_id)
        if not m.active:
            raise AlreadyClosed(f"measure {measure_id} was withdrawn")
        return m

    @in_unit(write=True)
    def add_measure(self, ctx: Ctx, cycle_id: str, kind: str, description: str, risk_ids: list[str]) -> Measure:
        c = self._editable(ctx, cycle_id)
        m = Measure(self._id("msr"), MeasureKind(kind), description, self._links(c, risk_ids))
        c.measures[m.id] = m
        self._log(ctx, "create", "measure", m.id, {"cycle_id": c.id, **asdict(m)})
        return m

    @in_unit(write=True)
    def relink_measure(self, ctx: Ctx, cycle_id: str, measure_id: str, risk_ids: list[str]) -> Measure:
        c = self._editable(ctx, cycle_id)
        m = self._live_measure(c, measure_id)
        before, m.risk_ids = m.risk_ids, self._links(c, risk_ids)
        self._log(ctx, "relink", "measure", m.id, {"cycle_id": c.id, "from": before, "to": m.risk_ids})
        return m

    @in_unit(write=True)
    def record_evidence(self, ctx: Ctx, cycle_id: str, measure_id: str, evidence_uri: str) -> Measure:
        c = self._editable(ctx, cycle_id)
        m = self._live_measure(c, measure_id)
        m.evidence_uri = evidence_uri
        self._log(ctx, "evidence", "measure", m.id, {"cycle_id": c.id, "evidence_uri": evidence_uri})
        return m

    @in_unit(write=True)
    def withdraw_measure(self, ctx: Ctx, cycle_id: str, measure_id: str, reason: str) -> Measure:
        """A measure added by mistake or dropped leaves the gates; the signer acknowledges it."""
        c = self._editable(ctx, cycle_id)
        m = self._live_measure(c, measure_id)
        m.withdrawn_reason = self._reason(reason, "withdrawing a measure")
        self._log(ctx, "withdraw", "measure", m.id, {"cycle_id": c.id, "reason": reason})
        return m

    @in_unit(write=True)
    def assess_vulnerable(self, ctx: Ctx, cycle_id: str, affects_minors: bool, other_groups: list[str], rationale: str) -> VulnerableGroups:
        c = self._editable(ctx, cycle_id)
        c.vulnerable = VulnerableGroups(affects_minors, list(dict.fromkeys(other_groups)), rationale)
        self._log(ctx, "assess_vulnerable", "cycle", c.id, {"cycle_id": c.id, **asdict(c.vulnerable)})
        return c.vulnerable

    # --- testing: metrics and thresholds are fixed before results (9(8)) ----
    @in_unit(write=True)
    def define_test(
        self, ctx: Ctx, cycle_id: str, measure_id: str, metric: str, metric_kind: str, comparator: str,
        threshold: float, confidence: float, setting: str = "lab", art60_ref: str | None = None,
    ) -> TestPlan:
        c = self._editable(ctx, cycle_id)
        self._live_measure(c, measure_id)
        if not c.policy.min_confidence <= confidence < 1:
            raise Invalid(f"confidence must be at least {c.policy.min_confidence} (the policy this cycle opened with) and below 1")
        if MetricKind(metric_kind) == MetricKind.PROPORTION and not 0 <= threshold <= 1:
            raise Invalid("a proportion's threshold lies between 0 and 1")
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

    @in_unit(write=True)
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

    @in_unit(write=True)
    def withdraw_test(self, ctx: Ctx, cycle_id: str, plan_id: str, reason: str) -> TestPlan:
        """A missed threshold cannot be edited away: the plan is withdrawn with a reason the signer must acknowledge."""
        c = self._editable(ctx, cycle_id)
        p = self._get(c.plans, plan_id)
        if p.withdrawn_reason is not None:
            raise AlreadyClosed(f"test plan {plan_id} is already withdrawn")
        p.withdrawn_reason = self._reason(reason, "withdrawing a test")
        self._log(ctx, "withdraw", "test_plan", p.id, {"cycle_id": c.id, "reason": reason})
        return p

    @in_unit(write=True)
    def void_result(self, ctx: Ctx, cycle_id: str, result_id: str, reason: str) -> TestResult:
        """A result recorded by mistake is voided, never removed; the signer must acknowledge it."""
        c = self._editable(ctx, cycle_id)
        r = self._get(c.results, result_id)
        if r.voided_reason is not None:
            raise AlreadyClosed(f"test result {result_id} is already voided")
        r.voided_reason = self._reason(reason, "voiding a result")
        self._log(ctx, "void", "test_result", r.id, {"cycle_id": c.id, "reason": reason})
        return r

    # --- people steps -------------------------------------------------------
    @in_unit(write=True)
    def submit(self, ctx: Ctx, cycle_id: str) -> Cycle:
        self._write_guard(ctx)
        c = self.cycle(ctx, cycle_id)
        submit(c, ctx.user, self.system(ctx, c.system_id).intended_purpose)
        self._log(ctx, "submit", "cycle", c.id, {"cycle_id": c.id, "content_hash": c.content_hash()})
        return c

    @in_unit(write=True)
    def recall(self, ctx: Ctx, cycle_id: str, reason: str) -> Cycle:
        self._write_guard(ctx)
        c = self.cycle(ctx, cycle_id)
        recall(c, reason)
        self._log(ctx, "recall", "cycle", c.id, {"cycle_id": c.id, "reason": reason})
        return c

    @in_unit(write=True)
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
            for other in t.cycles_of(c.system_id):
                if other.id != c.id and other.state == State.APPROVED:
                    other.state = State.SUPERSEDED
                    self._log(ctx, "supersede", "cycle", other.id, {"superseded_by": c.id})
        return c

    # --- lifecycle: review dates and the release gate (9(2), 9(8)) -----------
    @in_unit(write=False)
    def status(self, ctx: Ctx, system_id: str) -> dict:
        s = self.system(ctx, system_id)
        cycles = self._t(ctx).cycles_of(system_id)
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

    @in_unit(write=True)
    def release(self, ctx: Ctx, system_id: str, version: str) -> Release:
        """Placing on the market needs a current approved cycle, so its tests ran before release (9(8))."""
        self._write_guard(ctx)
        st = self.status(ctx, system_id)
        if not st["release_ready"]:
            raise Locked(f"system {system_id} cannot be released: {st['blockers']}")
        if version != st["approved_version"]:
            raise Locked(f"the approved cycle assessed version {st['approved_version']}, not {version}")
        r = Release(self._id("rel"), system_id, st["approved_cycle"], version, ctx.user, self.clock())
        self._t(ctx).add_release(r)
        self._log(ctx, "release", "system", system_id, asdict(r))
        return r

    @in_unit(write=False)
    def record(self, ctx: Ctx, cycle_id: str) -> dict:
        """The trail behind one cycle, for the Annex IV point 5 description of the risk management system."""
        c = self.cycle(ctx, cycle_id)
        events = [e for e in self._t(ctx).audit.events if e.payload.get("cycle_id") == c.id or e.entity_id == c.id]
        return {"cycle_id": c.id, "content_hash": c.content_hash(), "events": events, "audit": self.verify_audit(ctx)}

    # --- audit --------------------------------------------------------------
    @in_unit(write=False)
    def audit_events(self, ctx: Ctx):
        return self._t(ctx).audit.events

    @in_unit(write=False)
    def verify_audit(self, ctx: Ctx, anchor_seq: int | None = None, anchor_hash: str | None = None) -> dict:
        """Checks every link. A chain cut short at its end still links up, so a customer keeps the head it last saw
        (seq and hash) outside this system and passes it back as an anchor: if that event is gone or different, it shows."""
        events = self._t(ctx).audit.events
        broken = first_broken(events)
        anchor = None
        if anchor_seq is not None:
            if anchor_seq >= len(events) or anchor_seq < 0:
                anchor = "missing"
            else:
                anchor = "matches" if events[anchor_seq].hash == anchor_hash else "differs"
        head = {"seq": events[-1].seq, "hash": events[-1].hash} if events else None
        return {"events": len(events), "intact": broken is None and anchor in (None, "matches"),
                "first_broken_seq": broken, "anchor": anchor, "head": head}
