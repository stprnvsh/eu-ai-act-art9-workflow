"""Who can see and do what, and whether the trail can be trusted."""

import dataclasses

import pytest
from conftest import ANA, AUD, EVE, RIA, approve, complete_cycle, new_system, psql

from art9.audit import AuditEvent, _hash
from art9.service import Ctx
from art9.store import MemoryStore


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
    assert [e["entity"] for e in api.get("/v1/audit/events", EVE)] == ["member"], "only Eve joining globex"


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


def tamper(svc, sql_memory, sql_db):
    """Change the stored trail behind the service's back: in memory, or in the database as its owner."""
    if isinstance(svc.store, MemoryStore):
        sql_memory(svc.store._data["acme"].audit.events)
    else:
        r = psql(svc.store.dbname, "ALTER TABLE audit_event DISABLE TRIGGER audit_append_only; " + sql_db)
        assert r.returncode == 0, r.stderr


def test_the_audit_chain_detects_an_edited_or_deleted_event(svc, api):
    complete_cycle(api)
    ctx = Ctx("acme", "aud", "auditor")
    v = svc.verify_audit(ctx)
    assert (v["intact"], v["first_broken_seq"], v["events"]) == (True, None, len(svc.audit_events(ctx)))

    def edit(events):
        events[9] = dataclasses.replace(events[9], actor="mallory")

    tamper(svc, edit, "UPDATE audit_event SET actor = 'mallory' WHERE tenant_id = 'acme' AND seq = 9")
    assert svc.verify_audit(ctx)["first_broken_seq"] == 9


def test_a_deleted_event_breaks_the_chain(svc, api):
    complete_cycle(api)
    ctx = Ctx("acme", "aud", "auditor")
    tamper(svc, lambda events: events.pop(7), "DELETE FROM audit_event WHERE tenant_id = 'acme' AND seq = 7")
    assert svc.verify_audit(ctx)["first_broken_seq"] == 7


def forge(svc, ctx, *, renumber: bool, relink: bool) -> int:
    """Delete event 7 and recompute what a careful tamperer would for the events after it; returns the new length."""
    events = svc.audit_events(ctx)
    out = events[:7]
    for i, e in enumerate(events[8:], start=7):
        body = {**e.body(), "seq": i if renumber else e.seq, "prev_hash": out[-1].hash if relink else e.prev_hash}
        out.append(AuditEvent(**body, hash=_hash(body)))
    assert all(_hash(e.body()) == e.hash for e in out), "every hash is consistent with its event"
    sql = ["DELETE FROM audit_event WHERE tenant_id = 'acme' AND seq = 7"] + [
        f"UPDATE audit_event SET seq = {f.seq}, prev_hash = '{f.prev_hash}', hash = '{f.hash}' WHERE tenant_id = 'acme' AND seq = {e.seq}"
        for e, f in zip(events[8:], out[7:])]
    tamper(svc, lambda stored: stored.__setitem__(slice(None), out), "; ".join(sql))
    return len(out)


def test_a_deleted_event_shows_even_when_the_rest_are_renumbered_and_resealed(svc, api):
    """The numbering has no gap and every hash fits its event, but event 7 still points at the deleted one."""
    complete_cycle(api)
    ctx = Ctx("acme", "aud", "auditor")
    n = forge(svc, ctx, renumber=True, relink=False)
    assert (svc.verify_audit(ctx)["events"], svc.verify_audit(ctx)["first_broken_seq"]) == (n, 7)


def test_a_deleted_event_shows_as_a_gap_when_the_rest_are_relinked_and_resealed(svc, api):
    """Every link and hash fits, but the numbering jumps from 6 to 8."""
    complete_cycle(api)
    ctx = Ctx("acme", "aud", "auditor")
    forge(svc, ctx, renumber=False, relink=True)
    assert svc.verify_audit(ctx)["first_broken_seq"] == 7


def test_a_trail_rewritten_from_a_point_on_shows_only_against_a_kept_head(svc, api):
    """Renumbered, relinked and resealed, the trail is self-consistent; only a head kept outside this system shows it."""
    complete_cycle(api)
    ctx = Ctx("acme", "aud", "auditor")
    head, early = svc.verify_audit(ctx)["head"], svc.audit_events(ctx)[6]
    forge(svc, ctx, renumber=True, relink=True)
    v = svc.verify_audit(ctx)
    assert (v["first_broken_seq"], v["intact"]) == (None, True), "no check inside the system can see a full rewrite"
    kept = svc.verify_audit(ctx, head["seq"], head["hash"])
    assert (kept["anchor"], kept["intact"]) == ("missing", False)
    assert svc.verify_audit(ctx, early.seq, early.hash)["anchor"] == "matches", "a head kept from before event 7 cannot show it"


def test_a_trail_cut_short_shows_against_a_kept_head(svc, api):
    """Removing the newest events leaves a chain that still links up; the head a customer kept says otherwise."""
    cid, _ = complete_cycle(api)
    head = api.get("/v1/audit/verify", AUD)["head"]
    approve(api, cid)
    q = f"/v1/audit/verify?anchor_seq={head['seq']}&anchor_hash={head['hash']}"
    assert api.get(q, AUD)["anchor"] == "matches"
    n = head["seq"] - 3

    def cut(events):
        del events[n:]

    tamper(svc, cut, f"DELETE FROM audit_event WHERE tenant_id = 'acme' AND seq >= {n}")
    v = api.get(q, AUD)
    assert v["first_broken_seq"] is None, "what is left still links up"
    assert (v["anchor"], v["intact"]) == ("missing", False)
