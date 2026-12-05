import pathlib
import shutil
import subprocess
import time
import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from art9.api import create_app
from art9.auth import TokenConfig
from art9.service import Service
from art9.store import MemoryStore, PgStore

SCHEMA = pathlib.Path(__file__).parent.parent / "schema.sql"


class Clock:
    def __init__(self):
        self.t = datetime(2026, 12, 5, 9, 0, tzinfo=UTC)

    def __call__(self):
        self.t += timedelta(seconds=1)
        return self.t

    def advance(self, days: int) -> None:
        self.t += timedelta(days=days)


# --- identity: a test identity provider -----------------------------------------

KEY = ec.generate_private_key(ec.SECP256R1())
AUTH = TokenConfig(issuer="https://id.example.test", audience="art9", keys={"k1": KEY.public_key()})


def token(user: str, tenant: str = "acme", *, key=KEY, kid="k1", algorithm="ES256", lifetime=300, **claims) -> str:
    now = int(time.time())
    body = {"iss": AUTH.issuer, "aud": AUTH.audience, "sub": user, "org_id": tenant, "iat": now, "exp": now + lifetime, **claims}
    return jwt.encode({k: v for k, v in body.items() if v is not None}, key, algorithm=algorithm, headers={"kid": kid})


class Who:
    """A person signing in; a fresh token for every request. Their role comes from membership, not from here."""

    def __init__(self, user: str, tenant: str = "acme"):
        self.user, self.tenant = user, tenant

    def headers(self) -> dict:
        return {"Authorization": f"Bearer {token(self.user, self.tenant)}"}


ANA = Who("ana")  # preparer
BEN = Who("ben")  # second preparer
RIA = Who("ria")  # risk owner, signs
OLU = Who("olu")  # second risk owner
AUD = Who("aud")  # auditor
ADM = Who("adm")  # admin: manages people
EVE = Who("eve", "globex")  # risk owner at another organisation

PEOPLE = {
    "acme": [("ana", "Ana", "preparer"), ("ben", "Ben", "preparer"), ("ria", "Ria", "risk_owner"),
             ("olu", "Olu", "risk_owner"), ("aud", "Aud", "auditor"), ("adm", "Adm", "admin")],
    "globex": [("eve", "Eve", "risk_owner")],
}


# --- stores: every service test runs on memory and on PostgreSQL ------------------

def psql(db: str, sql: str) -> subprocess.CompletedProcess:
    return subprocess.run(["psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-d", db, "-c", sql], capture_output=True, text=True)


def pg_available() -> bool:
    return shutil.which("psql") is not None and psql("postgres", "select 1").returncode == 0


@pytest.fixture(scope="session")
def pg_template():
    """One database with the schema and a non-owner login role; each test gets a copy."""
    if not pg_available():
        pytest.skip("no local PostgreSQL")
    suffix = uuid.uuid4().hex[:8]
    tpl, role = f"art9_tpl_{suffix}", f"art9_app_{suffix}"
    assert psql("postgres", f"CREATE DATABASE {tpl}").returncode == 0
    try:
        r = subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", tpl, "-f", str(SCHEMA)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        r = psql(tpl, f"CREATE ROLE {role} LOGIN; GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}; "
                      f"GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {role};")
        assert r.returncode == 0, r.stderr
        yield tpl, role
    finally:
        psql("postgres", f"DROP DATABASE IF EXISTS {tpl} WITH (FORCE)")
        psql("postgres", f"DROP ROLE IF EXISTS {role}")


@pytest.fixture
def pg_db(pg_template):
    tpl, role = pg_template
    name = f"art9_t_{uuid.uuid4().hex[:8]}"
    assert psql("postgres", f"CREATE DATABASE {name} TEMPLATE {tpl}").returncode == 0
    try:
        yield name, role
    finally:
        psql("postgres", f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")


@pytest.fixture(params=["memory", "postgres"])
def store(request):
    if request.param == "memory":
        yield MemoryStore()
        return
    name, role = request.getfixturevalue("pg_db")
    s = PgStore(f"dbname={name} user={role}")
    s.dbname = name
    yield s
    s.close()


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def svc(clock, store):
    s = Service(clock=clock, store=store)
    for tenant, people in PEOPLE.items():
        for user, name, role in people:
            s.provision(tenant, user, name, role)
    return s


@pytest.fixture
def client(svc):
    return TestClient(create_app(svc, AUTH))


class Api:
    """Small helper so tests read as the risk team's steps."""

    def __init__(self, client, who=ANA):
        self.c, self.who = client, who

    def call(self, method, path, body=None, who=None):
        who = who or self.who
        headers = who.headers() if isinstance(who, Who) else who
        return self.c.request(method, path, json=body, headers=headers)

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
