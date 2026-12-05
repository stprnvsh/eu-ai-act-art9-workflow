"""Who can see and do what, and whether the trail can be trusted."""

import dataclasses

from conftest import ANA, AUD, RIA, as_, complete_cycle, new_system, approve

from art9.service import Ctx

EVE = as_(tenant="globex", user="eve", role="risk_owner")


def test_another_tenant_finds_nothing(api):
    cid, x = complete_cycle(api)
    sid = api.get(f"/v1/cycles/{cid}")["system_id"]
    for method, path, body in [
        ("GET", f"/v1/cycles/{cid}", None),
        ("GET", f"/v1/cycles/{cid}/gaps", None),
        ("GET", f"/v1/cycles/{cid}/record", None),
        ("GET", f"/v1/systems/{sid}/status", None),
        ("POST", f"/v1/cycles/{cid}/risks", {"title": "x", "harms": ["safety"], "context": "intended_use", "likelihood": 1, "severity": 1}),
        ("POST", f"/v1/systems/{sid}/cycles", {"trigger": "initial", "system_version": "1"}),
        ("POST", f"/v1/systems/{sid}/releases", {"version": "2.3.0"}),
    ]:
        assert api.status(method, path, body, EVE) == 404, path
    assert api.get("/v1/audit/events", EVE) == []


def test_a_request_without_a_valid_identity_is_refused(client):
    assert client.get("/v1/obligations/eu-ai-act/article-9").status_code == 200, "the law text is public"
    assert client.get("/v1/audit/verify").status_code == 401
    assert client.get("/v1/audit/verify", headers={"X-Tenant": "acme", "X-User": "ana"}).status_code == 401
    assert client.get("/v1/audit/verify", headers={**ANA, "X-Role": "admin"}).status_code == 401


def test_auditors_read_everything_and_change_nothing(api):
    cid, _ = complete_cycle(api)
    sid = api.get(f"/v1/cycles/{cid}")["system_id"]
    assert api.status("GET", f"/v1/cycles/{cid}", None, AUD) == 200
    assert api.status("GET", "/v1/audit/verify", None, AUD) == 200
    for method, path, body in [
        ("POST", f"/v1/cycles/{cid}/risks", {"title": "x", "harms": ["safety"], "context": "intended_use", "likelihood": 1, "severity": 1}),
        ("POST", f"/v1/cycles/{cid}/submit", None),
        ("POST", "/v1/systems", {"name": "x", "intended_purpose": "y"}),
        ("PUT", "/v1/policy", {"acceptable_score": 4, "review_interval_days": 90}),
        ("POST", f"/v1/systems/{sid}/releases", {"version": "2.3.0"}),
    ]:
        assert api.status(method, path, body, AUD) == 403, path


def test_every_write_is_in_the_trail_and_reads_are_not(api):
    cid, _ = complete_cycle(api)
    n = len(api.get("/v1/audit/events"))
    api.get(f"/v1/cycles/{cid}")
    api.get(f"/v1/cycles/{cid}/gaps")
    assert len(api.get("/v1/audit/events")) == n
    api.patch(f"/v1/cycles/{cid}/risks/{api.get(f'/v1/cycles/{cid}')['risks'][0]['id']}", {"title": "renamed"})
    assert len(api.get("/v1/audit/events")) == n + 1


def test_ids_reveal_nothing_about_other_tenants(api):
    a = new_system(api)
    b = api.post("/v1/systems", {"name": "x", "intended_purpose": "y"}, EVE)["id"]
    c = new_system(api)
    assert len({a, b, c}) == 3 and not any(i.split("-")[1].isdigit() for i in (a, b, c))


def test_the_audit_chain_detects_an_edited_or_deleted_event(svc, api):
    complete_cycle(api)
    ctx = Ctx("acme", "aud", "auditor")
    events = svc._tenants["acme"].audit.events
    assert svc.verify_audit(ctx) == {"events": len(events), "intact": True, "first_broken_seq": None}

    original = events[5]
    events[5] = dataclasses.replace(original, actor="mallory")
    assert svc.verify_audit(ctx)["first_broken_seq"] == 5

    events[5] = original
    del events[3]
    assert svc.verify_audit(ctx)["first_broken_seq"] == 3
