"""9(5): who may judge residual risk acceptable, and what they must have seen and said."""

from conftest import ADM, ANA, AUD, BEN, OLU, RIA, approve, complete_cycle, plan, result, risk, signoff_body, submit


def sign(api, cid, body, who=RIA):
    return api.call("POST", f"/v1/cycles/{cid}/signoff", body, who)


def test_a_second_person_approves_and_the_review_date_is_set(api):
    cid, _ = complete_cycle(api)
    done = approve(api, cid, conditions="Quarterly fairness audit")
    assert done["state"] == "approved"
    s = done["signoffs"][0]
    assert (s["by"], s["conditions"], s["attestations"]) == ("ria", "Quarterly fairness audit", ["9(4)", "9(5) last subparagraph"])
    assert done["review_due"].startswith("2027-12-05")


def test_only_a_risk_owner_signs(api):
    cid, _ = complete_cycle(api)
    body = signoff_body(submit(api, cid))
    assert sign(api, cid, body, BEN).status_code == 403, "a preparer"
    assert sign(api, cid, body, AUD).status_code == 403


def test_nobody_who_worked_on_the_cycle_signs_it(api):
    cid, x = complete_cycle(api)
    api.put(f"/v1/cycles/{cid}/risks/{x['misuse']['id']}/residual", {"likelihood": 1, "severity": 3}, who=RIA)
    body = signoff_body(submit(api, cid))
    api.put("/v1/members/ana", {"name": "Ana", "role": "risk_owner"}, who=ADM)
    assert sign(api, cid, body, ANA).status_code == 403, "the preparer, promoted to risk owner since"
    assert sign(api, cid, body, RIA).status_code == 403, "a risk owner who edited one estimate"
    assert sign(api, cid, body, OLU).status_code == 200


def test_whoever_opened_or_recalled_the_cycle_is_a_contributor(api):
    cid, _ = complete_cycle(api)
    sub = submit(api, cid)
    api.post(f"/v1/cycles/{cid}/recall", {"reason": "check one thing"}, who=OLU)
    sub = submit(api, cid)
    assert sign(api, cid, signoff_body(sub), OLU).status_code == 403
    assert sign(api, cid, signoff_body(sub), RIA).status_code == 200


def test_the_signer_names_the_exact_version_reviewed(api):
    cid, _ = complete_cycle(api)
    sub = submit(api, cid)
    assert sign(api, cid, {**signoff_body(sub), "reviewed_hash": "0" * 64}).status_code == 409
    assert api.get(f"/v1/cycles/{cid}")["state"] == "submitted"


def test_only_a_submitted_cycle_can_be_signed_and_only_once(api):
    cid, _ = complete_cycle(api)
    draft = api.get(f"/v1/cycles/{cid}")
    assert sign(api, cid, signoff_body(draft)).status_code == 409
    done = approve(api, cid)
    assert sign(api, cid, signoff_body(done), OLU).status_code == 409


def test_accepting_requires_acknowledging_every_exception(api):
    cid, x = complete_cycle(api)
    api.put(f"/v1/cycles/{cid}/risks/{x['bias']['id']}/residual", {"likelihood": 3, "severity": 3, "justification": "Best available"})
    p = plan(api, cid, x["fix"]["id"], "old_metric")
    api.post(f"/v1/cycles/{cid}/test-plans/{p['id']}/withdraw", {"reason": "wrong metric"})
    bad = result(api, cid, x["parity"]["id"], "ci:typo", estimate=0.1, bound=0.05, sample_size=10)
    api.post(f"/v1/cycles/{cid}/test-results/{bad['id']}/void", {"reason": "wrong dataset"})
    sub = submit(api, cid)
    expected = {x["bias"]["id"], x["misuse"]["id"], p["id"], bad["id"]}
    assert {i["id"] for i in sub["attention_items"]} == expected

    partial = sign(api, cid, signoff_body(sub, acknowledged=[x["bias"]["id"]]))
    assert partial.status_code == 422 and p["id"] in partial.json()["detail"]
    assert sign(api, cid, signoff_body(sub)).status_code == 200


def test_accepting_requires_the_signer_attestations(api):
    cid, _ = complete_cycle(api)
    sub = submit(api, cid)
    r = sign(api, cid, signoff_body(sub, attestations=["9(4)"]))
    assert r.status_code == 422 and "9(5) last subparagraph" in r.json()["detail"]


def test_a_rationale_is_required(api):
    cid, _ = complete_cycle(api)
    sub = submit(api, cid)
    assert sign(api, cid, signoff_body(sub, rationale="")).status_code == 422
    assert sign(api, cid, signoff_body(sub, rationale="   ")).status_code == 422, "whitespace is not a rationale"
    assert sign(api, cid, signoff_body(sub, decision="maybe")).status_code == 422


def test_a_rejection_goes_back_and_the_same_signer_judges_the_new_version(api):
    cid, _ = complete_cycle(api)
    first = submit(api, cid)
    back = sign(api, cid, signoff_body(first, decision="reject", rationale="Test on the 2026 applicant pool", acknowledged=[], attestations=[]))
    assert back.json()["state"] == "changes_requested"
    r = risk(api, cid, "intended_use", 2, 2, title="Older pool drift")
    api.put(f"/v1/cycles/{cid}/risks/{r['id']}/residual", {"likelihood": 2, "severity": 2})
    second = submit(api, cid)
    assert second["content_hash"] != first["content_hash"]
    assert sign(api, cid, signoff_body(first)).status_code == 409, "approving the old version is refused"
    assert sign(api, cid, signoff_body(second)).json()["state"] == "approved"


def test_an_earlier_review_can_be_set_but_not_a_later_one(api):
    cid, _ = complete_cycle(api)
    sub = submit(api, cid)
    assert sign(api, cid, signoff_body(sub, review_within_days=400)).status_code == 422
    done = sign(api, cid, signoff_body(sub, review_within_days=90)).json()
    assert done["review_due"].startswith("2027-03-05")


def test_acceptance_rechecks_gaps_that_arise_after_submission(api):
    cid, _ = complete_cycle(api)
    sub = submit(api, cid)
    sid = sub["system_id"]
    api.put(f"/v1/systems/{sid}/intended-purpose", {"intended_purpose": "rank and reject applicants automatically", "reason": "product change"})
    r = sign(api, cid, signoff_body(sub))
    assert r.status_code == 422 and any(g["clause"] == "9(2)(a)" for g in r.json()["gaps"])


def test_the_service_itself_refuses_a_blank_rationale(svc, api):
    """The API trims text, but the rule belongs to sign-off: a direct caller gets the same refusal."""
    from art9.service import Ctx
    from art9.workflow import Invalid

    cid, _ = complete_cycle(api)
    sub = submit(api, cid)
    body = signoff_body(sub)
    try:
        svc.sign_off(Ctx("acme", "ria", "risk_owner"), cid, "accept", " \t ", body["reviewed_hash"], body["acknowledged"], body["attestations"])
        raise AssertionError("a blank rationale was accepted")
    except Invalid:
        pass
