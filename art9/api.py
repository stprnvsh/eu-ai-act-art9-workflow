"""HTTP API for the Article 9 workflow.

Identity: a bearer token from the organisation's identity provider (auth.py) says who is
calling and for which organisation; the organisation's membership says in which role.
Input: text is normalised (NFC, trimmed) and may not be blank or hold control characters;
numbers must be finite, integers strict, and sizes are bounded.
"""

import json
import os
import unicodedata
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import AfterValidator, BaseModel as _BaseModel, ConfigDict, Field, StrictBool, StrictInt

from .auth import TokenConfig, Unauthenticated, verify
from .clauses import CATALOG_VERSION, CLAUSES, COVERAGE, SIGNER_CLAUSES, SOURCE, SOURCE_URL
from .model import Comparator, Context, Cycle, Harm, MeasureKind, MetricKind, RetireBasis, Role, Setting, Trigger
from .service import Ctx, NotFound, Service
from .store import MemoryStore, PgStore
from .workflow import GateFailed, WorkflowError


def _clean(v: str) -> str:
    v = unicodedata.normalize("NFC", v).strip()
    if not v:
        raise ValueError("must not be blank")
    if any(unicodedata.category(ch) == "Cc" and ch not in "\n\t" for ch in v):
        raise ValueError("must not contain control characters")
    return v


Text = Annotated[str, Field(max_length=4000), AfterValidator(_clean)]
Short = Annotated[str, Field(max_length=200), AfterValidator(_clean)]
Score = Annotated[StrictInt, Field(ge=1, le=5)]
Num = Annotated[float, Field(allow_inf_nan=False)]
Count = Annotated[StrictInt, Field(ge=0, le=10**9)]
Ids = Annotated[list[Short], Field(max_length=100)]


class BaseModel(_BaseModel):
    """Unknown fields are refused: a typo such as "likelyhood" must not be silently ignored."""

    model_config = ConfigDict(extra="forbid")


class SystemIn(BaseModel):
    name: Short
    intended_purpose: Text


class PurposeIn(BaseModel):
    intended_purpose: Text
    reason: Text


class PolicyIn(BaseModel):
    acceptable_score: Annotated[StrictInt, Field(ge=1, le=25)]
    review_interval_days: Annotated[StrictInt, Field(ge=1, le=3650)]
    min_confidence: Annotated[float, Field(gt=0.5, lt=1, allow_inf_nan=False)] = 0.9


class MemberIn(BaseModel):
    name: Short
    role: Role
    active: StrictBool = True


class CycleIn(BaseModel):
    trigger: Trigger
    trigger_ref: Short | None = None
    system_version: Short


class RiskIn(BaseModel):
    title: Text
    harms: Annotated[list[Harm], Field(min_length=1, max_length=3)]
    context: Context
    likelihood: Score
    severity: Score
    affects_vulnerable: StrictBool = False
    source_ref: Short | None = None
    design_infeasible_reason: Text | None = None


class RiskPatch(BaseModel):
    """Only the fields sent change. An explicit null for a required field is refused by the service."""

    title: Text | None = None
    harms: Annotated[list[Harm], Field(min_length=1, max_length=3)] | None = None
    context: Context | None = None
    likelihood: Score | None = None
    severity: Score | None = None
    affects_vulnerable: StrictBool | None = None
    source_ref: Short | None = None
    design_infeasible_reason: Text | None = None


class ResidualIn(BaseModel):
    likelihood: Score
    severity: Score
    justification: Text | None = None


class ReasonIn(BaseModel):
    reason: Text


class RetireIn(BaseModel):
    reason: Text
    basis: RetireBasis


class MeasureIn(BaseModel):
    kind: MeasureKind
    description: Text
    risk_ids: Ids = []


class LinksIn(BaseModel):
    risk_ids: Ids


class EvidenceIn(BaseModel):
    evidence_uri: Text


class VulnerableIn(BaseModel):
    affects_minors: StrictBool
    other_groups: Annotated[list[Short], Field(max_length=50)] = []
    rationale: Text


class TestPlanIn(BaseModel):
    measure_id: Short
    metric: Short
    metric_kind: MetricKind
    comparator: Comparator
    threshold: Num
    confidence: Num  # at least the cycle's policy minimum, and below 1: checked by the service
    setting: Setting = Setting.LAB
    art60_ref: Short | None = None


class ResultIn(BaseModel):
    run_ref: Short
    successes: Count | None = None
    trials: Annotated[StrictInt, Field(ge=1, le=10**9)] | None = None
    estimate: Num | None = None
    bound: Num | None = None
    sample_size: Annotated[StrictInt, Field(ge=1, le=10**9)] | None = None


class SignOffIn(BaseModel):
    decision: Literal["accept", "reject"]
    rationale: Text
    reviewed_hash: Short
    acknowledged: Ids = []
    attestations: Ids = []
    conditions: Text | None = None
    review_within_days: StrictInt | None = None


class ReleaseIn(BaseModel):
    version: Short


def view(svc: Service, c: Ctx, cyc: Cycle) -> dict:
    """Built inside the caller's unit of work, so it shows one consistent state, then detached as plain data."""
    return jsonable_encoder({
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
        "abandoned_reason": cyc.abandoned_reason,
        "gaps": [g.as_dict() for g in svc.gaps(c, cyc.id)],
    })


def _from_env() -> tuple[Service, TokenConfig | None]:
    url = os.environ.get("ART9_DATABASE_URL")
    svc = Service(store=PgStore(url) if url else MemoryStore())
    jwks_file = os.environ.get("ART9_JWKS_FILE")
    if not jwks_file:
        return svc, None  # no identity provider configured: every request is refused (fail closed)
    with open(jwks_file) as f:
        jwks = json.load(f)
    return svc, TokenConfig.from_jwks(os.environ["ART9_ISSUER"], os.environ["ART9_AUDIENCE"], jwks)


def create_app(service: Service | None = None, auth: TokenConfig | None = None) -> FastAPI:
    if service is None:
        service, auth = _from_env()
    svc = service
    app = FastAPI(title="Article 9 risk management workflow")
    bearer = HTTPBearer(auto_error=False)

    def ctx(cred: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]) -> Ctx:
        challenge = {"WWW-Authenticate": "Bearer"}
        if cred is None:
            raise HTTPException(401, "a bearer token is required", headers=challenge)
        try:
            tenant, subject = verify(cred.credentials, auth)
        except Unauthenticated as e:
            raise HTTPException(401, str(e), headers=challenge) from e
        return svc.who(tenant, subject)

    C = Annotated[Ctx, Depends(ctx)]

    @app.exception_handler(RequestValidationError)
    async def _invalid(_: Request, exc: RequestValidationError):
        # the offending input is left out: it may be huge, or a number JSON cannot carry (NaN, Infinity)
        errors = [{"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]} for e in exc.errors()]
        return JSONResponse({"detail": errors}, status_code=422)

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

    @app.get("/v1/members")
    def members(c: C):
        return svc.members(c)

    @app.put("/v1/members/{user_id}")
    def put_member(user_id: str, body: MemberIn, c: C):
        return svc.put_member(c, user_id, body.name, body.role, body.active)

    @app.put("/v1/policy")
    def set_policy(body: PolicyIn, c: C):
        return svc.set_policy(c, body.acceptable_score, body.review_interval_days, body.min_confidence)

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
        with svc.unit(c, write=True):
            return view(svc, c, svc.open_cycle(c, system_id, body.trigger, body.trigger_ref, body.system_version))

    @app.get("/v1/cycles/{cycle_id}")
    def get_cycle(cycle_id: str, c: C):
        with svc.unit(c, write=False):
            return view(svc, c, svc.cycle(c, cycle_id))

    @app.get("/v1/cycles/{cycle_id}/gaps")
    def get_gaps(cycle_id: str, c: C):
        return [g.as_dict() for g in svc.gaps(c, cycle_id)]

    @app.post("/v1/cycles/{cycle_id}/abandon")
    def abandon(cycle_id: str, body: ReasonIn, c: C):
        with svc.unit(c, write=True):
            return view(svc, c, svc.abandon_cycle(c, cycle_id, body.reason))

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

    @app.post("/v1/cycles/{cycle_id}/measures/{measure_id}/withdraw")
    def withdraw_measure(cycle_id: str, measure_id: str, body: ReasonIn, c: C):
        return svc.withdraw_measure(c, cycle_id, measure_id, body.reason)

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
        with svc.unit(c, write=True):
            return view(svc, c, svc.submit(c, cycle_id))

    @app.post("/v1/cycles/{cycle_id}/recall")
    def recall(cycle_id: str, body: ReasonIn, c: C):
        with svc.unit(c, write=True):
            return view(svc, c, svc.recall(c, cycle_id, body.reason))

    @app.post("/v1/cycles/{cycle_id}/signoff")
    def sign_off(cycle_id: str, body: SignOffIn, c: C):
        with svc.unit(c, write=True):
            cyc = svc.sign_off(
                c, cycle_id, body.decision, body.rationale, body.reviewed_hash, body.acknowledged,
                body.attestations, body.conditions, body.review_within_days,
            )
            return view(svc, c, cyc)

    @app.get("/v1/cycles/{cycle_id}/record")
    def record(cycle_id: str, c: C):
        return jsonable_encoder(svc.record(c, cycle_id))

    @app.get("/v1/audit/events")
    def audit_events(c: C):
        return svc.audit_events(c)

    @app.get("/v1/audit/verify")
    def audit_verify(c: C, anchor_seq: int | None = None, anchor_hash: str | None = None):
        return svc.verify_audit(c, anchor_seq, anchor_hash)

    return app


app = create_app()
