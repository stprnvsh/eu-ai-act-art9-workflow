"""HTTP API for the Article 9 workflow.

Identity comes from headers here to keep the slice small. In production the tenant,
user and role come from the verified token, never from the request body.
"""

from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel as _BaseModel, ConfigDict, Field

from .clauses import CATALOG_VERSION, CLAUSES, COVERAGE, SIGNER_CLAUSES, SOURCE, SOURCE_URL
from .model import Comparator, Context, Cycle, Harm, MeasureKind, MetricKind, RetireBasis, Setting, Trigger
from .service import Ctx, NotFound, Service
from .workflow import GateFailed, WorkflowError

Score = Annotated[int, Field(ge=1, le=5)]
Text = Annotated[str, Field(min_length=1)]
ROLES = {"preparer", "risk_owner", "auditor"}


class BaseModel(_BaseModel):
    """Unknown fields are refused: a typo such as "likelyhood" must not be silently ignored."""

    model_config = ConfigDict(extra="forbid")


class SystemIn(BaseModel):
    name: Text
    intended_purpose: Text


class PurposeIn(BaseModel):
    intended_purpose: Text
    reason: Text


class PolicyIn(BaseModel):
    acceptable_score: Annotated[int, Field(ge=1, le=25)]
    review_interval_days: Annotated[int, Field(ge=1, le=3650)]


class CycleIn(BaseModel):
    trigger: Trigger
    trigger_ref: str | None = None
    system_version: Text


class RiskIn(BaseModel):
    title: Text
    harms: list[Harm] = Field(min_length=1)
    context: Context
    likelihood: Score
    severity: Score
    affects_vulnerable: bool = False
    source_ref: str | None = None
    design_infeasible_reason: str | None = None


class RiskPatch(BaseModel):
    title: Text | None = None
    harms: list[Harm] | None = Field(default=None, min_length=1)
    context: Context | None = None
    likelihood: Score | None = None
    severity: Score | None = None
    affects_vulnerable: bool | None = None
    source_ref: str | None = None
    design_infeasible_reason: str | None = None


class ResidualIn(BaseModel):
    likelihood: Score
    severity: Score
    justification: str | None = None


class ReasonIn(BaseModel):
    reason: Text


class RetireIn(BaseModel):
    reason: Text
    basis: RetireBasis


class MeasureIn(BaseModel):
    kind: MeasureKind
    description: Text
    risk_ids: list[str] = []


class LinksIn(BaseModel):
    risk_ids: list[str]


class EvidenceIn(BaseModel):
    evidence_uri: Text


class VulnerableIn(BaseModel):
    affects_minors: bool
    other_groups: list[str] = []
    rationale: Text


class TestPlanIn(BaseModel):
    measure_id: str
    metric: Text
    metric_kind: MetricKind
    comparator: Comparator
    threshold: float
    confidence: Annotated[float, Field(ge=0.5, lt=1)]
    setting: Setting = Setting.LAB
    art60_ref: str | None = None


class ResultIn(BaseModel):
    run_ref: Text
    successes: Annotated[int, Field(ge=0)] | None = None
    trials: Annotated[int, Field(ge=1)] | None = None
    estimate: float | None = None
    bound: float | None = None
    sample_size: Annotated[int, Field(ge=1)] | None = None


class SignOffIn(BaseModel):
    decision: Literal["accept", "reject"]
    rationale: Text
    reviewed_hash: str
    acknowledged: list[str] = []
    attestations: list[str] = []
    conditions: str | None = None
    review_within_days: int | None = None


class ReleaseIn(BaseModel):
    version: Text


def view(svc: Service, c: Ctx, cyc: Cycle) -> dict:
    return {
        "id": cyc.id,
        "system_id": cyc.system_id,
        "state": cyc.state,
        "trigger": cyc.trigger,
        "trigger_ref": cyc.trigger_ref,
        "system_version": cyc.system_version,
        "intended_purpose": cyc.intended_purpose,
        "policy": cyc.policy,
        "catalog_version": cyc.catalog_version,
        "content_hash": cyc.content_hash(),
        "risks": list(cyc.risks.values()),
        "measures": list(cyc.measures.values()),
        "test_plans": list(cyc.plans.values()),
        "test_results": list(cyc.results.values()),
        "vulnerable_groups": cyc.vulnerable,
        "overall_residual": cyc.overall_residual(),
        "attention_items": cyc.attention_items(),
        "signer_attests": SIGNER_CLAUSES,
        "signoffs": cyc.signoffs,
        "review_due": cyc.review_due,
        "gaps": [g.as_dict() for g in svc.gaps(c, cyc.id)],
    }


def create_app(service: Service | None = None) -> FastAPI:
    svc = service or Service()
    app = FastAPI(title="Article 9 risk management workflow")

    def ctx(
        x_tenant: Annotated[str | None, Header()] = None,
        x_user: Annotated[str | None, Header()] = None,
        x_role: Annotated[str | None, Header()] = None,
    ) -> Ctx:
        if not (x_tenant and x_user and x_role in ROLES):
            raise HTTPException(401, "missing or invalid identity")
        return Ctx(x_tenant, x_user, x_role)

    C = Annotated[Ctx, Depends(ctx)]

    @app.exception_handler(NotFound)
    async def _nf(_: Request, exc: NotFound):
        return JSONResponse({"detail": f"not found: {exc}"}, status_code=404)

    @app.exception_handler(WorkflowError)
    async def _wf(_: Request, exc: WorkflowError):
        body: dict = {"detail": str(exc)}
        if isinstance(exc, GateFailed):
            body["gaps"] = [g.as_dict() for g in exc.gaps]
        return JSONResponse(body, status_code=exc.status)

    @app.get("/v1/obligations/eu-ai-act/article-9")
    def obligation():
        return {
            "source": SOURCE, "url": SOURCE_URL, "version": CATALOG_VERSION,
            "clauses": [{"clause": k, "text": v, "covered_by": COVERAGE[k][0], "how": COVERAGE[k][1]} for k, v in CLAUSES.items()],
        }

    @app.put("/v1/policy")
    def set_policy(body: PolicyIn, c: C):
        return svc.set_policy(c, body.acceptable_score, body.review_interval_days)

    @app.post("/v1/systems", status_code=201)
    def create_system(body: SystemIn, c: C):
        return svc.create_system(c, body.name, body.intended_purpose)

    @app.put("/v1/systems/{system_id}/intended-purpose")
    def set_purpose(system_id: str, body: PurposeIn, c: C):
        return svc.set_intended_purpose(c, system_id, body.intended_purpose, body.reason)

    @app.get("/v1/systems/{system_id}/status")
    def status(system_id: str, c: C):
        return svc.status(c, system_id)

    @app.post("/v1/systems/{system_id}/releases", status_code=201)
    def release(system_id: str, body: ReleaseIn, c: C):
        return svc.release(c, system_id, body.version)

    @app.post("/v1/systems/{system_id}/cycles", status_code=201)
    def open_cycle(system_id: str, body: CycleIn, c: C):
        return view(svc, c, svc.open_cycle(c, system_id, body.trigger, body.trigger_ref, body.system_version))

    @app.get("/v1/cycles/{cycle_id}")
    def get_cycle(cycle_id: str, c: C):
        return view(svc, c, svc.cycle(c, cycle_id))

    @app.get("/v1/cycles/{cycle_id}/gaps")
    def get_gaps(cycle_id: str, c: C):
        return [g.as_dict() for g in svc.gaps(c, cycle_id)]

    @app.post("/v1/cycles/{cycle_id}/risks", status_code=201)
    def add_risk(cycle_id: str, body: RiskIn, c: C):
        return svc.add_risk(c, cycle_id, **body.model_dump())

    @app.patch("/v1/cycles/{cycle_id}/risks/{risk_id}")
    def update_risk(cycle_id: str, risk_id: str, body: RiskPatch, c: C):
        return svc.update_risk(c, cycle_id, risk_id, body.model_dump(exclude_unset=True))

    @app.post("/v1/cycles/{cycle_id}/risks/{risk_id}/retire")
    def retire_risk(cycle_id: str, risk_id: str, body: RetireIn, c: C):
        return svc.retire_risk(c, cycle_id, risk_id, body.reason, body.basis)

    @app.put("/v1/cycles/{cycle_id}/risks/{risk_id}/residual")
    def set_residual(cycle_id: str, risk_id: str, body: ResidualIn, c: C):
        return svc.set_residual(c, cycle_id, risk_id, body.likelihood, body.severity, body.justification)

    @app.post("/v1/cycles/{cycle_id}/measures", status_code=201)
    def add_measure(cycle_id: str, body: MeasureIn, c: C):
        return svc.add_measure(c, cycle_id, body.kind, body.description, body.risk_ids)

    @app.put("/v1/cycles/{cycle_id}/measures/{measure_id}/risks")
    def relink(cycle_id: str, measure_id: str, body: LinksIn, c: C):
        return svc.relink_measure(c, cycle_id, measure_id, body.risk_ids)

    @app.put("/v1/cycles/{cycle_id}/measures/{measure_id}/evidence")
    def evidence(cycle_id: str, measure_id: str, body: EvidenceIn, c: C):
        return svc.record_evidence(c, cycle_id, measure_id, body.evidence_uri)

    @app.put("/v1/cycles/{cycle_id}/vulnerable-groups")
    def vulnerable(cycle_id: str, body: VulnerableIn, c: C):
        return svc.assess_vulnerable(c, cycle_id, body.affects_minors, body.other_groups, body.rationale)

    @app.post("/v1/cycles/{cycle_id}/test-plans", status_code=201)
    def define_test(cycle_id: str, body: TestPlanIn, c: C):
        return svc.define_test(
            c, cycle_id, body.measure_id, body.metric, body.metric_kind, body.comparator,
            body.threshold, body.confidence, body.setting, body.art60_ref,
        )

    @app.post("/v1/cycles/{cycle_id}/test-plans/{plan_id}/results", status_code=201)
    def record_result(cycle_id: str, plan_id: str, body: ResultIn, c: C):
        return svc.record_result(
            c, cycle_id, plan_id, body.run_ref, successes=body.successes, trials=body.trials,
            estimate=body.estimate, bound=body.bound, sample_size=body.sample_size,
        )

    @app.post("/v1/cycles/{cycle_id}/test-plans/{plan_id}/withdraw")
    def withdraw(cycle_id: str, plan_id: str, body: ReasonIn, c: C):
        return svc.withdraw_test(c, cycle_id, plan_id, body.reason)

    @app.post("/v1/cycles/{cycle_id}/test-results/{result_id}/void")
    def void(cycle_id: str, result_id: str, body: ReasonIn, c: C):
        return svc.void_result(c, cycle_id, result_id, body.reason)

    @app.post("/v1/cycles/{cycle_id}/submit")
    def submit(cycle_id: str, c: C):
        return view(svc, c, svc.submit(c, cycle_id))

    @app.post("/v1/cycles/{cycle_id}/recall")
    def recall(cycle_id: str, body: ReasonIn, c: C):
        return view(svc, c, svc.recall(c, cycle_id, body.reason))

    @app.post("/v1/cycles/{cycle_id}/signoff")
    def sign_off(cycle_id: str, body: SignOffIn, c: C):
        cyc = svc.sign_off(
            c, cycle_id, body.decision, body.rationale, body.reviewed_hash, body.acknowledged,
            body.attestations, body.conditions, body.review_within_days,
        )
        return view(svc, c, cyc)

    @app.get("/v1/cycles/{cycle_id}/record")
    def record(cycle_id: str, c: C):
        return svc.record(c, cycle_id)

    @app.get("/v1/audit/events")
    def audit_events(c: C):
        return svc.audit_events(c)

    @app.get("/v1/audit/verify")
    def audit_verify(c: C):
        return svc.verify_audit(c)

    return app


app = create_app()
