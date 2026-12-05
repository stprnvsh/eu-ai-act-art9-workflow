"""Signing in: a bearer token from the identity provider, verified on every request."""

import base64
import hashlib
import hmac
import json
import time

import jwt
from conftest import ANA, EVE, KEY, approve, complete_cycle, signoff_body, submit, token
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

PROTECTED = "/v1/audit/verify"


def bearer(tok: str) -> dict:
    return {"Authorization": f"Bearer {tok}"}


def b64(obj) -> str:
    raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def test_the_law_text_is_public_and_everything_else_needs_a_token(client):
    assert client.get("/v1/obligations/eu-ai-act/article-9").status_code == 200
    r = client.get(PROTECTED)
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    assert client.get(PROTECTED, headers={"Authorization": "Basic YW5hOnB3"}).status_code == 401
    assert client.get(PROTECTED, headers={"X-Tenant": "acme", "X-User": "ana", "X-Role": "risk_owner"}).status_code == 401
    assert client.get(PROTECTED, headers=bearer(token("ana"))).status_code == 200  # positive control


def test_a_token_that_does_not_verify_is_refused(client):
    now = int(time.time())
    other = ec.generate_private_key(ec.SECP256R1())
    good = token("ana")
    head, _, sig = good.split(".")
    cases = {
        "signed by another key": token("ana", key=other),
        "unknown key id": token("ana", kid="k9"),
        "expired": token("ana", iat=now - 1000, exp=now - 100),
        "not valid yet": token("ana", nbf=now + 600),
        "issued in the future": token("ana", iat=now + 600, exp=now + 900),
        "another issuer": token("ana", iss="https://id.evil.test"),
        "another audience": token("ana", aud="some-other-app"),
        "no expiry": token("ana", exp=None),
        "no subject": token("ana", sub=None),
        "no organisation": token("ana", org_id=None),
        "lives too long": token("ana", lifetime=86_400),
        "payload swapped": ".".join([head, b64({"sub": "ria", "org_id": "acme", "iss": "https://id.example.test",
                                                "aud": "art9", "iat": now, "exp": now + 300}), sig]),
        "not a token": "not.a.token",
    }
    for name, tok in cases.items():
        assert client.get(PROTECTED, headers=bearer(tok)).status_code == 401, name


def test_unsigned_tokens_and_the_public_key_as_a_secret_are_refused(client):
    now = int(time.time())
    claims = {"sub": "ana", "org_id": "acme", "iss": "https://id.example.test", "aud": "art9", "iat": now, "exp": now + 300}
    unsigned = f"{b64({'alg': 'none', 'kid': 'k1'})}.{b64(claims)}."
    pem = KEY.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    signing_input = f"{b64({'alg': 'HS256', 'kid': 'k1'})}.{b64(claims)}"
    confused = f"{signing_input}.{b64(hmac.new(pem, signing_input.encode(), hashlib.sha256).digest())}"
    for name, tok in {"alg none": unsigned, "HS256 keyed with the public key": confused}.items():
        assert client.get(PROTECTED, headers=bearer(tok)).status_code == 401, name


def test_the_organisation_comes_from_the_token_not_from_headers(api, client):
    cid, _ = complete_cycle(api)
    forged = {**EVE.headers(), "X-Tenant": "acme", "X-User": "ria", "X-Role": "risk_owner"}
    assert client.get(f"/v1/cycles/{cid}", headers=forged).status_code == 404, "Eve stays in globex"


def test_a_valid_token_for_someone_outside_the_organisation_is_refused(client):
    assert client.get(PROTECTED, headers=bearer(token("zoe"))).status_code == 403, "never joined acme"
    assert client.get(PROTECTED, headers=bearer(token("ana", tenant="globex"))).status_code == 403, "Ana is not in globex"


def test_a_role_claimed_in_the_token_grants_nothing(api, client):
    cid, _ = complete_cycle(api)
    body = signoff_body(submit(api, cid))
    tok = token("ben", role="risk_owner", roles=["risk_owner", "admin"])
    assert client.post(f"/v1/cycles/{cid}/signoff", json=body, headers=bearer(tok)).status_code == 403
    assert client.put("/v1/members/ben", json={"name": "Ben", "role": "risk_owner"}, headers=bearer(tok)).status_code == 403


def test_signing_works_end_to_end_with_tokens(api):
    cid, _ = complete_cycle(api)
    assert approve(api, cid)["signoffs"][0]["by"] == "ria", "the subject from the token"
    assert api.get("/v1/audit/events", ANA)[-1]["actor"] == "ria"
