"""9(2) and 9(8) over time: locking, superseding, review dates, acceptance criteria and the release gate."""

from conftest import AUD, BEN, RIA, approve, complete_cycle, new_system, risk, submit


def status(api, sid):
    return api.get(f"/v1/systems/{sid}/status")


def test_an_approved_cycle_is_locked_and_the_next_one_supersedes_it(api):
    first, _ = complete_cycle(api)
    sid = api.get(f"/v1/cycles/{first}")["system_id"]
    other, _ = complete_cycle(api)
    approve(api, first)
    approve(api, other)
    assert api.status("POST", f"/v1/cycles/{first}/risks", {"title": "late", "harms": ["safety"], "context": "intended_use", "likelihood": 1, "severity": 1}) == 409

    second, _ = complete_cycle(api, trigger="periodic_review", system_id=sid, version="2.4.0")
    approve(api, second)
    assert api.get(f"/v1/cycles/{first}")["state"] == "superseded"
    assert api.get(f"/v1/cycles/{second}")["state"] == "approved"
    assert api.get(f"/v1/cycles/{other}")["state"] == "approved", "another system's cycle is untouched"
    assert api.status("POST", f"/v1/cycles/{first}/recall", {"reason": "x"}) == 409


def test_a_system_is_released_only_on_a_current_approved_cycle_for_that_version(api):
    cid, _ = complete_cycle(api, version="2.3.0")
    sid = api.get(f"/v1/cycles/{cid}")["system_id"]
    st = status(api, sid)
    assert (st["release_ready"], st["open_cycle"]) == (False, cid)
    assert api.status("POST", f"/v1/systems/{sid}/releases", {"version": "2.3.0"}) == 409

    approve(api, cid)
    assert status(api, sid)["release_ready"] is True
    assert api.status("POST", f"/v1/systems/{sid}/releases", {"version": "2.4.0"}) == 409, "a version nobody assessed"
    rel = api.post(f"/v1/systems/{sid}/releases", {"version": "2.3.0"})
    assert rel["cycle_id"] == cid
    assert any(e["action"] == "release" for e in api.get("/v1/audit/events"))


def test_an_overdue_review_blocks_release_until_a_new_cycle_is_approved(api, clock):
    cid, _ = complete_cycle(api)
    sid = api.get(f"/v1/cycles/{cid}")["system_id"]
    approve(api, cid)
    clock.advance(366)
    st = status(api, sid)
    assert st["release_ready"] is False and "review was due" in st["blockers"][0]
    assert api.status("POST", f"/v1/systems/{sid}/releases", {"version": "2.3.0"}) == 409, "the assessed version, but overdue"
    nxt, _ = complete_cycle(api, trigger="periodic_review", system_id=sid)
    approve(api, nxt)
    assert status(api, sid)["release_ready"] is True


def test_a_new_intended_purpose_blocks_release_until_reassessed(api):
    cid, _ = complete_cycle(api)
    sid = api.get(f"/v1/cycles/{cid}")["system_id"]
    approve(api, cid)
    assert api.status("PUT", f"/v1/systems/{sid}/intended-purpose", {"intended_purpose": "x"}) == 422, "a reason is required"
    api.put(f"/v1/systems/{sid}/intended-purpose", {"intended_purpose": "rank applicants and propose salaries", "reason": "new feature"})
    st = status(api, sid)
    assert st["release_ready"] is False and "intended purpose changed" in st["blockers"][0]
    nxt, _ = complete_cycle(api, trigger="substantial_modification", system_id=sid)
    assert api.get(f"/v1/cycles/{nxt}")["intended_purpose"] == "rank applicants and propose salaries"
    approve(api, nxt)
    assert status(api, sid)["release_ready"] is True


def test_acceptance_criteria_belong_to_risk_owners_and_open_cycles_keep_theirs(api):
    open_cid, _ = complete_cycle(api)
    assert api.status("PUT", "/v1/policy", {"acceptable_score": 4, "review_interval_days": 180}) == 403
    api.put("/v1/policy", {"acceptable_score": 4, "review_interval_days": 180}, who=RIA)
    assert api.get(f"/v1/cycles/{open_cid}")["policy"]["acceptable_score"] == 6
    assert api.gaps(open_cid) == []

    new_cid, _ = complete_cycle(api)
    cyc = api.get(f"/v1/cycles/{new_cid}")
    assert cyc["policy"] == {"acceptable_score": 4, "review_interval_days": 180, "min_confidence": 0.9}
    assert any(g["clause"] == "9(5)" for g in cyc["gaps"]), "the bias residual of 6 is now above 4"


def test_a_post_market_signal_opens_a_cycle_on_a_released_system(api):
    cid, _ = complete_cycle(api)
    sid = api.get(f"/v1/cycles/{cid}")["system_id"]
    approve(api, cid)
    api.post(f"/v1/systems/{sid}/releases", {"version": "2.3.0"})
    pm, _ = complete_cycle(api, trigger="post_market_signal", trigger_ref="pmm/complaint-41", system_id=sid)
    assert any(g["clause"] == "9(2)(c)" for g in api.gaps(pm))
    assert status(api, sid)["release_ready"] is True, "the approved cycle stays in force while the new one is worked on"


def test_the_record_holds_the_cycle_trail_for_the_technical_documentation(api):
    cid, _ = complete_cycle(api)
    approve(api, cid)
    rec = api.get(f"/v1/cycles/{cid}/record")
    actions = [e["action"] for e in rec["events"]]
    assert actions[0] == "open" and actions[-1] == "signoff"
    assert rec["audit"]["intact"] is True
