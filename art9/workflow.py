"""The parts of Article 9 as gates, and the cycle's state transitions.

The steps in 9(2) are iterative, not a fixed sequence, so they are not states. A risk
team works in any order; gaps() tells them which paragraph is still open and why, and
submission is refused until the list is empty. Only the people steps are states:
submitted, recalled, approved or sent back, superseded.
"""

from datetime import datetime, timedelta

from . import clauses
from .clauses import Gap
from .model import EDITABLE, Context, Cycle, MeasureKind, RetireBasis, SignOff, State, Trigger


class WorkflowError(Exception):
    status = 409


class Locked(WorkflowError):
    """The cycle is not in a state that allows this."""


class GateFailed(WorkflowError):
    status = 422

    def __init__(self, gaps: list[Gap]):
        super().__init__("Article 9 requirements are still open")
        self.gaps = gaps


class FourEyes(WorkflowError):
    status = 403


class StaleReview(WorkflowError):
    """The signer reviewed a different version of the cycle than the one now stored."""


class Forbidden(WorkflowError):
    status = 403


class Invalid(WorkflowError):
    status = 422


def gaps(c: Cycle, current_purpose: str | None = None) -> list[Gap]:
    out: list[Gap] = []
    risks = c.active_risks()
    measures = c.active_measures()
    live_measure_ids = {m.id for m in measures}
    live_plans = [p for p in c.plans.values() if p.withdrawn_reason is None and p.measure_id in live_measure_ids]
    acceptable = c.policy.acceptable_score

    if c.catalog_version != clauses.CATALOG_VERSION:
        out.append(Gap("9(1)", f"checked against Article 9 catalogue {c.catalog_version}; the current one is {clauses.CATALOG_VERSION}"))
    if current_purpose is not None and current_purpose != c.intended_purpose:
        out.append(Gap("9(2)(a)", "the system's intended purpose changed after this cycle opened; its risks were identified against the old one"))

    if not any(r.context == Context.INTENDED_USE for r in risks):
        out.append(Gap("9(2)(a)", "no risk identified under the intended purpose"))
    if not any(r.context == Context.FORESEEABLE_MISUSE for r in risks):
        out.append(Gap("9(2)(b)", "no risk evaluated under reasonably foreseeable misuse"))
    if c.trigger == Trigger.POST_MARKET_SIGNAL and not any(
        r.context == Context.POST_MARKET and r.source_ref == c.trigger_ref for r in risks
    ):
        out.append(Gap("9(2)(c)", f"cycle opened by post-market record {c.trigger_ref} but no risk evaluates it"))

    active_ids = {r.id for r in risks}
    covered = {rid for m in measures for rid in m.risk_ids}
    # only a design or mitigation measure, which 9(6) requires to be tested, can back a lower residual
    reduced_by = {rid for m in measures if m.kind != MeasureKind.DEPLOYER_INFORMATION for rid in m.risk_ids}
    for r in risks:
        if r.score > acceptable and r.id not in covered:
            out.append(Gap("9(2)(d)", f"risk {r.id} '{r.title}' scores {r.score} and has no measure"))
        designed = any(m.kind == MeasureKind.DESIGN and r.id in m.risk_ids for m in measures)
        if r.score > acceptable and not designed and not r.design_infeasible_reason:
            out.append(Gap("9(5)(a)", f"risk {r.id} '{r.title}' has no design measure and no reason why design cannot address it"))
        if r.residual_score is None:
            out.append(Gap("9(5)", f"risk {r.id}: residual risk not estimated"))
        elif r.residual_score > acceptable and not r.residual_justification:
            out.append(Gap("9(5)", f"risk {r.id}: residual score {r.residual_score} is above {acceptable} with no justification"))
        if r.residual_score is not None and r.residual_score < r.score and r.id not in reduced_by:
            out.append(Gap("9(5)", f"risk {r.id}: residual {r.residual_score} is below inherent {r.score}, but no design or mitigation measure addresses it"))

    told = {rid for m in measures if m.kind == MeasureKind.DEPLOYER_INFORMATION for rid in m.risk_ids}
    for r in c.risks.values():
        if r.retired_basis == RetireBasis.OUTSIDE_9_3 and r.id not in told:
            out.append(Gap("9(3)", f"risk {r.id} was set aside as not reasonably mitigable, but no Article 13 information tells deployers about it"))
    if not any(m.kind == MeasureKind.DEPLOYER_INFORMATION for m in measures):
        out.append(Gap("9(5)(c)", "no information for deployers under Article 13"))
    for m in measures:
        if m.kind != MeasureKind.DEPLOYER_INFORMATION and not active_ids.intersection(m.risk_ids):
            out.append(Gap("9(2)(d)", f"measure {m.id} addresses no active risk"))
        if not m.evidence_uri:
            out.append(Gap("9(1)", f"measure {m.id} has no evidence that it is implemented"))
        if m.kind != MeasureKind.DEPLOYER_INFORMATION and not any(p.measure_id == m.id for p in live_plans):
            out.append(Gap("9(6)", f"measure {m.id} is not tested"))

    for p in live_plans:
        res = c.latest_result(p.id)
        if res is None:
            out.append(Gap("9(8)", f"test {p.id} ({p.metric} {p.comparator} {p.threshold} at {p.confidence:.0%}) has no result"))
        elif not res.passes(p):
            out.append(Gap("9(8)", f"test {p.id}: {p.metric} bound {res.bound:.4f} at {p.confidence:.0%} misses {p.comparator} {p.threshold}"))

    if c.vulnerable is None:
        out.append(Gap("9(9)", "impact on persons under 18 and other vulnerable groups not assessed"))
    else:
        affected = c.vulnerable.affects_minors or bool(c.vulnerable.other_groups)
        flagged = any(r.affects_vulnerable for r in risks)
        if affected and not flagged:
            out.append(Gap("9(9)", "vulnerable groups are affected but no risk addresses them"))
        if flagged and not affected:
            out.append(Gap("9(9)", "a risk affects vulnerable groups but the assessment says none are affected"))
    return out


def require_editable(c: Cycle) -> None:
    if c.state not in EDITABLE:
        raise Locked(f"cycle {c.id} is {c.state}; open a new cycle to change it")


def submit(c: Cycle, actor: str, current_purpose: str) -> None:
    require_editable(c)
    open_gaps = gaps(c, current_purpose)
    if open_gaps:
        raise GateFailed(open_gaps)
    c.state = State.SUBMITTED
    c.submitted_by = actor


def abandon(c: Cycle, reason: str) -> None:
    """Close a cycle opened by mistake or overtaken by events. It stays on record, with its reason."""
    require_editable(c)
    if not reason.strip():
        raise Invalid("abandoning a cycle needs a reason")
    c.state = State.ABANDONED
    c.abandoned_reason = reason


def recall(c: Cycle, reason: str) -> None:
    """The team takes a submission back to fix something before anyone signs it."""
    if c.state != State.SUBMITTED:
        raise Locked(f"cycle {c.id} is {c.state}, not submitted")
    if not reason.strip():
        raise Invalid("a recall needs a reason")
    c.state = State.DRAFT
    c.submitted_by = None


def sign_off(
    c: Cycle,
    *,
    actor: str,
    role: str,
    contributors: set[str],
    decision: str,
    rationale: str,
    reviewed_hash: str,
    acknowledged: list[str],
    attestations: list[str],
    current_purpose: str,
    now: datetime,
    conditions: str | None = None,
    review_within_days: int | None = None,
) -> SignOff:
    """9(5): someone who did not prepare the cycle judges each residual risk and the overall one acceptable."""
    if role != "risk_owner":
        raise Forbidden("only a risk owner can sign off")
    if c.state != State.SUBMITTED:
        raise Locked(f"cycle {c.id} is {c.state}, not submitted")
    if actor in contributors:
        raise FourEyes(f"{actor} contributed to cycle {c.id} and cannot sign it off")
    if reviewed_hash != c.content_hash():
        raise StaleReview("the cycle changed since the version you reviewed")
    if decision not in {"accept", "reject"} or not rationale.strip():
        raise Invalid("decision must be accept or reject, with a rationale")
    if decision == "accept":
        missing = [i["id"] for i in c.attention_items() if i["id"] not in acknowledged]
        if missing:
            raise Invalid(f"acknowledge each of these before accepting: {missing}")
        unattested = [k for k in clauses.SIGNER_CLAUSES if k not in attestations]
        if unattested:
            raise Invalid(f"attest to these parts of Article 9 before accepting: {unattested}")
        still_open = gaps(c, current_purpose)
        if still_open:
            raise GateFailed(still_open)
        if review_within_days is not None and not 0 < review_within_days <= c.policy.review_interval_days:
            raise Invalid(f"review_within_days must be between 1 and the policy's {c.policy.review_interval_days}")
    s = SignOff(decision, actor, rationale, reviewed_hash, list(acknowledged), list(attestations), conditions, now)
    c.signoffs.append(s)
    if decision == "accept":
        c.state = State.APPROVED
        c.approved_at = now
        c.review_due = now + timedelta(days=review_within_days or c.policy.review_interval_days)
    else:
        c.state = State.CHANGES_REQUESTED
    return s
