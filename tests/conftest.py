from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from art9.api import create_app
from art9.service import Service


class Clock:
    def __init__(self):
        self.t = datetime(2026, 12, 5, 9, 0, tzinfo=UTC)

    def __call__(self):
        self.t += timedelta(seconds=1)
        return self.t

    def advance(self, days: int) -> None:
        self.t += timedelta(days=days)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def svc(clock):
    return Service(clock=clock)


@pytest.fixture
def client(svc):
    return TestClient(create_app(svc))


def as_(tenant="acme", user="ana", role="preparer"):
    return {"X-Tenant": tenant, "X-User": user, "X-Role": role}


ANA = as_(user="ana")  # preparer
BEN = as_(user="ben")  # second preparer
RIA = as_(user="ria", role="risk_owner")  # signer
OLU = as_(user="olu", role="risk_owner")  # second signer
AUD = as_(user="aud", role="auditor")


class Api:
    """Small helper so tests read as the risk team's steps."""

    def __init__(self, client, who=ANA):
        self.c, self.who = client, who

    def call(self, method, path, body=None, who=None):
        return self.c.request(method, path, json=body, headers=who or self.who)

    def _ok(self, r):
        assert r.status_code in (200, 201), (r.status_code, r.json())
        return r.json()

    def post(self, path, body=None, who=None):
        return self._ok(self.call("POST", path, body or {}, who))

    def put(self, path, body, who=None):
        return self._ok(self.call("PUT", path, body, who))

    def patch(self, path, body, who=None):
        return self._ok(self.call("PATCH", path, body, who))

    def get(self, path, who=None):
        return self._ok(self.call("GET", path, None, who))

    def status(self, method, path, body=None, who=None) -> int:
        return self.call(method, path, body, who).status_code

    def gaps(self, cid):
        return self.get(f"/v1/cycles/{cid}/gaps")

    def clauses(self, cid):
        return {g["clause"] for g in self.gaps(cid)}


@pytest.fixture
def api(client):
    return Api(client)


def new_system(api, purpose="rank job applicants for interview"):
    return api.post("/v1/systems", {"name": "CV screener", "intended_purpose": purpose})["id"]


def new_cycle(api, trigger="initial", trigger_ref=None, system_id=None, version="2.3.0"):
    system_id = system_id or new_system(api)
    return api.post(f"/v1/systems/{system_id}/cycles", {"trigger": trigger, "trigger_ref": trigger_ref, "system_version": version})


def risk(api, cid, context="intended_use", likelihood=2, severity=2, **kw):
    body = {"title": kw.pop("title", f"{context} risk"), "harms": kw.pop("harms", ["fundamental_rights"]),
            "context": context, "likelihood": likelihood, "severity": severity, **kw}
    return api.post(f"/v1/cycles/{cid}/risks", body)


def plan(api, cid, measure_id, metric="m", kind="estimate", comparator=">=", threshold=0.8, confidence=0.95, **kw):
    return api.post(f"/v1/cycles/{cid}/test-plans", {
        "measure_id": measure_id, "metric": metric, "metric_kind": kind, "comparator": comparator,
        "threshold": threshold, "confidence": confidence, **kw,
    })


def result(api, cid, plan_id, run_ref="ci:run/1", **kw):
    return api.post(f"/v1/cycles/{cid}/test-plans/{plan_id}/results", {"run_ref": run_ref, **kw})


def complete_cycle(api, trigger="initial", trigger_ref=None, system_id=None, version="2.3.0"):
    """A cycle that meets every gate, built the way a risk team would fill it in."""
    cid = new_cycle(api, trigger, trigger_ref, system_id, version)["id"]
    bias = risk(api, cid, "intended_use", 4, 4, title="Ranks women lower for technical roles")
    misuse = risk(api, cid, "foreseeable_misuse", 3, 4, title="Recruiters auto-reject below a score", affects_vulnerable=True,
                  design_infeasible_reason="Recruiters act outside the model; design cannot stop how a score is used")
    fix = api.post(f"/v1/cycles/{cid}/measures", {"kind": "design", "description": "Remove gender proxies; reweigh training data", "risk_ids": [bias["id"]]})
    ux = api.post(f"/v1/cycles/{cid}/measures", {"kind": "mitigation", "description": "No auto-reject; a person reviews every rejection", "risk_ids": [misuse["id"]]})
    info = api.post(f"/v1/cycles/{cid}/measures", {"kind": "deployer_information", "description": "Instructions for use: limits and oversight duties"})
    for m, uri in [(fix, "git:abc123"), (ux, "git:def456"), (info, "doc:ifu-v3")]:
        api.put(f"/v1/cycles/{cid}/measures/{m['id']}/evidence", {"evidence_uri": uri})
    parity = plan(api, cid, fix["id"], "selection_rate_ratio", "estimate", ">=", 0.8, 0.95)
    result(api, cid, parity["id"], "ci:run/812", estimate=0.86, bound=0.82, sample_size=4000)
    review = plan(api, cid, ux["id"], "share_of_rejections_without_review", "proportion", "<=", 0.01, 0.99)
    result(api, cid, review["id"], "ci:run/813", successes=0, trials=1000)
    api.put(f"/v1/cycles/{cid}/risks/{bias['id']}/residual", {"likelihood": 2, "severity": 3})
    api.put(f"/v1/cycles/{cid}/risks/{misuse['id']}/residual", {"likelihood": 1, "severity": 4})
    api.put(f"/v1/cycles/{cid}/vulnerable-groups", {"affects_minors": False, "other_groups": ["older applicants"], "rationale": "Adults only; age bias tested"})
    return cid, {"bias": bias, "misuse": misuse, "fix": fix, "ux": ux, "info": info, "parity": parity, "review": review}


def submit(api, cid, who=None):
    return api.post(f"/v1/cycles/{cid}/submit", who=who)


def signoff_body(cyc, decision="accept", rationale="Overall residual risk acceptable", acknowledged=None, **kw):
    ack = [i["id"] for i in cyc["attention_items"]] if acknowledged is None else acknowledged
    return {"decision": decision, "rationale": rationale, "reviewed_hash": cyc["content_hash"], "acknowledged": ack,
            "attestations": kw.pop("attestations", cyc["signer_attests"]), **kw}


def approve(api, cid, who=RIA, **kw):
    sub = submit(api, cid)
    return api.post(f"/v1/cycles/{cid}/signoff", signoff_body(sub, **kw), who=who)
