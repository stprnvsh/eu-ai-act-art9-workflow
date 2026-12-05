"""Staff turnover: people join, change role, leave and come back, while cycles are in flight."""

from conftest import ADM, ANA, AUD, BEN, OLU, RIA, Who, approve, complete_cycle, new_system, risk, signoff_body, submit

from art9.service import Ctx
from art9.workflow import Forbidden


def sign(api, cid, body, who):
    return api.call("POST", f"/v1/cycles/{cid}/signoff", body, who)


def set_member(api, user, role, active=True, name=None):
    return api.put(f"/v1/members/{user}", {"name": name or user.title(), "role": role, "active": active}, who=ADM)


def test_someone_who_leaves_is_refused_on_their_next_request(api):
    cid, _ = complete_cycle(api)
    assert api.status("GET", f"/v1/cycles/{cid}", None, BEN) == 200  # positive control
    set_member(api, "ben", "preparer", active=False)
    assert api.status("GET", f"/v1/cycles/{cid}", None, BEN) == 403, "a token that has not expired yet is not enough"
    assert api.status("POST", f"/v1/cycles/{cid}/risks", {"title": "x", "harms": ["safety"], "context": "intended_use",
                                                          "likelihood": 1, "severity": 1}, BEN) == 403


def test_access_is_checked_again_inside_each_request(svc, api):
    """Between signing in and writing, the person may have been removed: the write checks again."""
    cid, _ = complete_cycle(api)
    ben = svc.who("acme", "ben")
    set_member(api, "ben", "preparer", active=False)
    try:
        svc.add_risk(ben, cid, title="late", harms=["safety"], context="intended_use", likelihood=1, severity=1,
                     affects_vulnerable=False, source_ref=None, design_infeasible_reason=None)
        raise AssertionError("a removed person wrote to the cycle")
    except Forbidden:
        pass


def test_a_role_change_applies_to_a_request_already_under_way(svc, api):
    """Ria signed in as a risk owner; before her sign-off is written she is made a preparer: it is refused."""
    cid, _ = complete_cycle(api)
    cyc = submit(api, cid)
    ria = svc.who("acme", "ria")
    sign_now = lambda: svc.sign_off(ria, cid, "accept", "residual acceptable", cyc["content_hash"],  # noqa: E731
                                    [i["id"] for i in cyc["attention_items"]], cyc["signer_attests"])
    set_member(api, "ria", "preparer")
    try:
        sign_now()
        raise AssertionError("a demoted risk owner signed")
    except Forbidden:
        pass
    assert api.get(f"/v1/cycles/{cid}", AUD)["state"] == "submitted"
    set_member(api, "ria", "risk_owner")
    assert sign_now().state == "approved"  # positive control: the same call, with the role she holds again


def test_the_work_and_signatures_of_people_who_left_stay_valid(api):
    cid, _ = complete_cycle(api)
    approve(api, cid)
    sid = api.get(f"/v1/cycles/{cid}", AUD)["system_id"]
    set_member(api, "ana", "preparer", active=False)
    set_member(api, "ria", "risk_owner", active=False)
    cyc = api.get(f"/v1/cycles/{cid}", AUD)
    assert cyc["state"] == "approved" and cyc["signoffs"][0]["by"] == "ria"
    assert api.get(f"/v1/systems/{sid}/status", AUD)["release_ready"]
    assert api.post(f"/v1/systems/{sid}/releases", {"version": "2.3.0"}, who=OLU)["cycle_id"] == cid
    assert api.get("/v1/audit/verify", AUD)["intact"]


def test_another_risk_owner_takes_over_a_review_from_someone_who_left(api):
    cid, _ = complete_cycle(api)
    body = signoff_body(submit(api, cid))
    set_member(api, "ria", "risk_owner", active=False)
    assert sign(api, cid, body, RIA).status_code == 403
    assert sign(api, cid, body, OLU).status_code == 200


def test_a_demoted_risk_owner_cannot_sign_from_their_next_request(api):
    cid, _ = complete_cycle(api)
    body = signoff_body(submit(api, cid))
    set_member(api, "ria", "preparer")
    assert sign(api, cid, body, RIA).status_code == 403
    set_member(api, "ria", "risk_owner")
    assert sign(api, cid, body, RIA).status_code == 200


def test_someone_who_returns_still_counts_as_a_contributor(api):
    cid, _ = complete_cycle(api)
    body = signoff_body(submit(api, cid))
    set_member(api, "ana", "preparer", active=False)
    set_member(api, "ana", "risk_owner")  # back, in a new role
    assert sign(api, cid, body, ANA).status_code == 403, "Ana prepared this cycle"


def test_a_new_colleague_with_the_same_name_is_a_different_person(api):
    """People are their identity provider's subject, never their name: a second Ana is not the first."""
    cid, _ = complete_cycle(api)
    body = signoff_body(submit(api, cid))
    set_member(api, "ana-2", "risk_owner", name="Ana")
    done = sign(api, cid, body, Who("ana-2"))
    assert done.status_code == 200 and done.json()["signoffs"][0]["by"] == "ana-2"


def test_only_admins_manage_people_and_never_their_own_access(api):
    body = {"name": "Ben", "role": "risk_owner", "active": True}
    for who in (ANA, RIA, AUD):
        assert api.status("PUT", "/v1/members/ben", body, who) == 403
    assert api.status("PUT", "/v1/members/adm", {"name": "Adm", "role": "risk_owner", "active": True}, ADM) == 403
    assert api.status("PUT", "/v1/members/ben", {**body, "role": "superuser"}, ADM) == 422
    assert api.status("PUT", "/v1/members/ben", body, ADM) == 200  # positive control
    assert api.status("GET", "/v1/members", None, ANA) == 403
    assert {m["user_id"]: m["role"] for m in api.get("/v1/members", AUD)}["ben"] == "risk_owner"


def test_admins_manage_people_but_do_no_risk_work(api):
    cid, _ = complete_cycle(api)
    sid = api.get(f"/v1/cycles/{cid}")["system_id"]
    assert api.status("POST", "/v1/systems", {"name": "x", "intended_purpose": "y"}, ADM) == 403
    assert api.status("POST", f"/v1/cycles/{cid}/risks", {"title": "x", "harms": ["safety"], "context": "intended_use",
                                                          "likelihood": 1, "severity": 1}, ADM) == 403
    assert api.status("PUT", "/v1/policy", {"acceptable_score": 4, "review_interval_days": 90}, ADM) == 403
    body = signoff_body(submit(api, cid))
    assert sign(api, cid, body, ADM).status_code == 403
    assert api.status("POST", f"/v1/systems/{sid}/releases", {"version": "2.3.0"}, ADM) == 403


def test_every_change_of_membership_is_in_the_trail(api):
    set_member(api, "ben", "auditor")
    set_member(api, "ben", "auditor", active=False)
    events = [e for e in api.get("/v1/audit/events", AUD) if e["entity"] == "member" and e["entity_id"] == "ben"]
    assert [e["actor"] for e in events] == ["provisioning", "adm", "adm"]
    assert events[1]["payload"]["before"]["role"] == "preparer" and events[1]["payload"]["after"]["role"] == "auditor"
    assert events[2]["payload"]["after"]["active"] is False
