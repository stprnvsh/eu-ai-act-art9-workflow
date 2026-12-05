"""The mistakes people make while filling in a cycle, and how each one is corrected without losing the record."""

from conftest import ANA, BEN, complete_cycle, new_cycle, new_system, plan, result, risk, submit


def events(api, action):
    return [e for e in api.get("/v1/audit/events") if e["action"] == action]


def test_a_typo_in_a_risk_is_fixed_and_the_old_text_kept_in_the_trail(api):
    cid, x = complete_cycle(api)
    api.patch(f"/v1/cycles/{cid}/risks/{x['bias']['id']}", {"title": "Ranks women lower for engineering roles"})
    ev = events(api, "update")[-1]
    assert ev["payload"]["before"]["title"] == "Ranks women lower for technical roles"
    assert ev["payload"]["after"]["title"] == "Ranks women lower for engineering roles"
    assert api.gaps(cid) == []


def test_changing_likelihood_or_severity_clears_the_residual_estimate(api):
    cid, x = complete_cycle(api)
    api.patch(f"/v1/cycles/{cid}/risks/{x['bias']['id']}", {"severity": 5})
    assert [g["clause"] for g in api.gaps(cid) if x["bias"]["id"] in g["detail"]] == ["9(5)"]


def test_a_risk_cannot_be_given_unknown_fields_or_edited_once_retired(api):
    cid, x = complete_cycle(api)
    r = risk(api, cid, "intended_use")
    assert api.status("PATCH", f"/v1/cycles/{cid}/risks/{r['id']}", {"score": 1}) == 422
    assert api.status("PATCH", f"/v1/cycles/{cid}/risks/{r['id']}", {"likelyhood": 5}) == 422, "a typo is not silently ignored"
    api.post(f"/v1/cycles/{cid}/risks/{r['id']}/retire", {"reason": "Duplicate of the bias risk", "basis": "duplicate"})
    assert api.status("PATCH", f"/v1/cycles/{cid}/risks/{r['id']}", {"title": "x"}) == 409, "retired is final"


def test_a_risk_entered_by_mistake_is_retired_not_deleted(api):
    cid, x = complete_cycle(api)
    r = risk(api, cid, "intended_use", 3, 3, title="Wrong system")
    assert x["bias"]["id"] not in api.gaps(cid) and r["id"] in str(api.gaps(cid))
    api.post(f"/v1/cycles/{cid}/risks/{r['id']}/retire", {"reason": "Belongs to the chatbot assessment", "basis": "entered_in_error"})
    assert api.gaps(cid) == []
    cyc = api.get(f"/v1/cycles/{cid}")
    assert r["id"] in [k["id"] for k in cyc["risks"]], "still in the record"
    assert {"id": r["id"], "kind": "retired_risk:entered_in_error", "reason": "Belongs to the chatbot assessment"} in cyc["attention_items"]


def test_retiring_needs_a_reason_and_a_basis(api):
    cid, x = complete_cycle(api)
    path = f"/v1/cycles/{cid}/risks/{x['bias']['id']}/retire"
    assert api.status("POST", path, {"reason": "", "basis": "duplicate"}) == 422
    assert api.status("POST", path, {"reason": "x"}) == 422
    assert api.status("POST", path, {"reason": "x", "basis": "because"}) == 422


def test_retiring_the_only_risk_a_measure_addresses_leaves_the_measure_orphaned(api):
    cid, x = complete_cycle(api)
    api.post(f"/v1/cycles/{cid}/risks/{x['misuse']['id']}/retire", {"reason": "Merged into another risk", "basis": "duplicate"})
    assert any(g["clause"] == "9(2)(d)" and x["ux"]["id"] in g["detail"] for g in api.gaps(cid))


def test_a_measure_linked_to_the_wrong_risk_is_relinked(api):
    cid, x = complete_cycle(api)
    api.put(f"/v1/cycles/{cid}/measures/{x['ux']['id']}/risks", {"risk_ids": [x["bias"]["id"]]})
    assert any(g["clause"] == "9(2)(d)" and x["misuse"]["id"] in g["detail"] for g in api.gaps(cid))
    api.put(f"/v1/cycles/{cid}/measures/{x['ux']['id']}/risks", {"risk_ids": [x["misuse"]["id"]]})
    assert api.gaps(cid) == []
    assert events(api, "relink")[-1]["payload"]["from"] == [x["bias"]["id"]]


def test_a_measure_cannot_link_to_a_risk_outside_its_cycle(api):
    cid, x = complete_cycle(api)
    other_cid, y = complete_cycle(api)
    body = {"kind": "design", "description": "x", "risk_ids": [y["bias"]["id"]]}
    assert api.status("POST", f"/v1/cycles/{cid}/measures", body) == 422
    assert api.status("PUT", f"/v1/cycles/{cid}/measures/{x['fix']['id']}/risks", {"risk_ids": ["risk-nope"]}) == 422


def test_a_wrong_evidence_link_is_replaced_and_both_kept_in_the_trail(api):
    cid, x = complete_cycle(api)
    api.put(f"/v1/cycles/{cid}/measures/{x['fix']['id']}/evidence", {"evidence_uri": "git:fixed999"})
    uris = [e["payload"]["evidence_uri"] for e in events(api, "evidence") if e["entity_id"] == x["fix"]["id"]]
    assert uris == ["git:abc123", "git:fixed999"]


def test_a_result_recorded_by_mistake_is_voided_not_deleted(api):
    cid, x = complete_cycle(api)
    bad = result(api, cid, x["parity"]["id"], "ci:run/wrong-model", estimate=0.5, bound=0.45, sample_size=100)
    assert api.clauses(cid) == {"9(8)"}
    api.post(f"/v1/cycles/{cid}/test-results/{bad['id']}/void", {"reason": "Ran against the old model"})
    assert api.gaps(cid) == []
    cyc = api.get(f"/v1/cycles/{cid}")
    assert bad["id"] in [r["id"] for r in cyc["test_results"]]
    assert {"id": bad["id"], "kind": "voided_result", "reason": "Ran against the old model"} in cyc["attention_items"]


def test_unknown_ids_are_not_found(api):
    cid, x = complete_cycle(api)
    assert api.status("PUT", f"/v1/cycles/{cid}/risks/risk-nope/residual", {"likelihood": 1, "severity": 1}) == 404
    assert api.status("POST", f"/v1/cycles/{cid}/test-plans", {"measure_id": "msr-nope", "metric": "m", "metric_kind": "estimate", "comparator": ">=", "threshold": 1, "confidence": 0.9}) == 404
    assert api.status("POST", f"/v1/cycles/{cid}/test-results/tr-nope/void", {"reason": "x"}) == 404
    assert api.status("POST", "/v1/systems/sys-nope/cycles", {"trigger": "initial", "system_version": "1"}) == 404
    assert api.status("GET", "/v1/cycles/cyc-nope") == 404


def test_out_of_range_input_is_refused(api):
    cid = new_cycle(api)["id"]
    good = {"title": "x", "harms": ["safety"], "context": "intended_use", "likelihood": 1, "severity": 1}
    for bad in [{"likelihood": 0}, {"severity": 6}, {"harms": []}, {"harms": ["reputation"]}, {"context": "edge_case"}, {"title": ""}]:
        assert api.status("POST", f"/v1/cycles/{cid}/risks", {**good, **bad}) == 422, bad
    sid = new_system(api)
    assert api.status("POST", f"/v1/systems/{sid}/cycles", {"trigger": "whenever", "system_version": "1"}) == 422
    assert api.status("POST", f"/v1/systems/{sid}/cycles", {"trigger": "initial"}) == 422


def test_a_submitted_cycle_cannot_be_edited_but_can_be_recalled(api):
    cid, x = complete_cycle(api)
    submit(api, cid)
    assert api.status("POST", f"/v1/cycles/{cid}/risks", {"title": "late", "harms": ["safety"], "context": "intended_use", "likelihood": 1, "severity": 1}) == 409
    assert api.status("POST", f"/v1/cycles/{cid}/submit") == 409, "a double submit is refused"
    assert api.status("POST", f"/v1/cycles/{cid}/recall", {"reason": ""}) == 422
    back = api.post(f"/v1/cycles/{cid}/recall", {"reason": "Forgot the region risk"}, who=BEN)
    assert back["state"] == "draft"
    risk(api, cid, "intended_use", 2, 2, title="Scores drift by region")
    assert api.status("POST", f"/v1/cycles/{cid}/recall", {"reason": "again"}) == 409, "only a submitted cycle can be recalled"


def test_a_system_has_one_open_cycle_at_a_time(api):
    cid, _ = complete_cycle(api)
    sid = api.get(f"/v1/cycles/{cid}")["system_id"]
    assert api.status("POST", f"/v1/systems/{sid}/cycles", {"trigger": "periodic_review", "system_version": "2.3.0"}) == 409
