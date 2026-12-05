"""Each part of Article 9 that the system checks, through the API a risk team uses."""

from conftest import ANA, complete_cycle, new_cycle, new_system, plan, result, risk

import art9.clauses


def test_an_empty_cycle_lists_the_open_paragraphs_in_the_official_wording(api):
    cyc = new_cycle(api)
    assert {g["clause"] for g in cyc["gaps"]} == {"9(2)(a)", "9(2)(b)", "9(5)(c)", "9(9)"}
    misuse = next(g for g in cyc["gaps"] if g["clause"] == "9(2)(b)")
    assert misuse["requirement"].startswith("the estimation and evaluation of the risks")


def test_every_paragraph_of_article_9_is_accounted_for(api):
    ob = api.get("/v1/obligations/eu-ai-act/article-9")
    assert [c["clause"] for c in ob["clauses"]][:2] == ["9(1)", "9(2)"]
    assert {c["clause"] for c in ob["clauses"]} >= {f"9({n})" for n in range(1, 11)}
    assert all(c["covered_by"] in {"gate", "signer", "scope"} and c["how"] for c in ob["clauses"])
    assert new_cycle(api)["catalog_version"] == ob["version"]


def test_submission_is_refused_while_paragraphs_are_open(api):
    cid = new_cycle(api)["id"]
    r = api.call("POST", f"/v1/cycles/{cid}/submit")
    assert r.status_code == 422
    assert {g["clause"] for g in r.json()["gaps"]} == {"9(2)(a)", "9(2)(b)", "9(5)(c)", "9(9)"}
    assert api.get(f"/v1/cycles/{cid}")["state"] == "draft"


def test_a_complete_cycle_has_no_gaps(api):
    cid, _ = complete_cycle(api)
    assert api.gaps(cid) == []


# 9(2)(c) -------------------------------------------------------------------

def test_a_post_market_cycle_must_name_its_signal(api):
    sid = new_system(api)
    body = {"trigger": "post_market_signal", "system_version": "2.3.1"}
    assert api.status("POST", f"/v1/systems/{sid}/cycles", body) == 422


def test_a_post_market_cycle_needs_a_risk_citing_that_signal(api):
    cid, _ = complete_cycle(api, trigger="post_market_signal", trigger_ref="pmm/incident-17")
    found = [g for g in api.gaps(cid) if g["clause"] == "9(2)(c)"]
    assert len(found) == 1 and "pmm/incident-17" in found[0]["detail"]

    other = risk(api, cid, "post_market", 2, 3, source_ref="pmm/incident-03")
    api.put(f"/v1/cycles/{cid}/risks/{other['id']}/residual", {"likelihood": 2, "severity": 3})
    assert "9(2)(c)" in api.clauses(cid), "a risk from a different record does not count"

    r = risk(api, cid, "post_market", 2, 3, source_ref="pmm/incident-17", title="Career gaps penalised")
    api.put(f"/v1/cycles/{cid}/risks/{r['id']}/residual", {"likelihood": 2, "severity": 3})
    assert api.gaps(cid) == []


def test_a_post_market_risk_must_cite_its_record(api):
    cid = new_cycle(api)["id"]
    body = {"title": "x", "harms": ["safety"], "context": "post_market", "likelihood": 1, "severity": 1}
    assert api.status("POST", f"/v1/cycles/{cid}/risks", body) == 422


# 9(2)(d) -------------------------------------------------------------------

def test_a_risk_above_the_acceptance_score_needs_a_measure(api):
    cid, _ = complete_cycle(api)
    r = risk(api, cid, "intended_use", 3, 3, title="Scores drift by region")
    found = [g for g in api.gaps(cid) if g["clause"] == "9(2)(d)"]
    assert len(found) == 1 and r["id"] in found[0]["detail"]


def test_a_risk_within_the_acceptance_score_needs_no_measure(api):
    cid, _ = complete_cycle(api)
    r = risk(api, cid, "intended_use", 2, 3)
    api.put(f"/v1/cycles/{cid}/risks/{r['id']}/residual", {"likelihood": 2, "severity": 3})
    assert api.gaps(cid) == []


def test_a_measure_must_address_an_active_risk(api):
    cid, x = complete_cycle(api)
    api.put(f"/v1/cycles/{cid}/measures/{x['ux']['id']}/risks", {"risk_ids": []})
    assert {g["clause"] for g in api.gaps(cid) if x["ux"]["id"] in g["detail"]} == {"9(2)(d)"}


# 9(5) ----------------------------------------------------------------------

def test_every_risk_needs_a_residual_estimate(api):
    cid, _ = complete_cycle(api)
    r = risk(api, cid, "intended_use", 2, 2)
    assert [g["clause"] for g in api.gaps(cid) if r["id"] in g["detail"]] == ["9(5)"]


def test_a_residual_above_the_acceptance_score_needs_a_justification(api):
    cid, x = complete_cycle(api)
    path = f"/v1/cycles/{cid}/risks/{x['bias']['id']}/residual"
    api.put(path, {"likelihood": 3, "severity": 3})
    assert api.clauses(cid) == {"9(5)"}
    api.put(path, {"likelihood": 3, "severity": 3, "justification": "No less biased alternative; human review on every decision"})
    assert api.gaps(cid) == []


def test_residual_risk_cannot_exceed_inherent_risk(api):
    cid, x = complete_cycle(api)
    assert api.status("PUT", f"/v1/cycles/{cid}/risks/{x['misuse']['id']}/residual", {"likelihood": 4, "severity": 4}) == 422


# 9(5)(c), 9(1), 9(6) ---------------------------------------------------------

def test_deployer_information_is_required(api):
    cid, x = complete_cycle(api)
    assert api.gaps(cid) == []
    cid2 = new_cycle(api)["id"]
    assert "9(5)(c)" in api.clauses(cid2)


def test_a_measure_needs_evidence_and_a_test(api):
    cid, x = complete_cycle(api)
    m = api.post(f"/v1/cycles/{cid}/measures", {"kind": "mitigation", "description": "Cap bulk scoring", "risk_ids": [x["misuse"]["id"]]})
    assert {g["clause"] for g in api.gaps(cid) if m["id"] in g["detail"]} == {"9(1)", "9(6)"}
    api.put(f"/v1/cycles/{cid}/measures/{m['id']}/evidence", {"evidence_uri": "git:0a1b2c"})
    p = plan(api, cid, m["id"], "max_scores_per_recruiter_hour", "estimate", "<=", 200, 0.95)
    result(api, cid, p["id"], estimate=180, bound=190, sample_size=720)
    assert api.gaps(cid) == []


# 9(7), 9(8) ----------------------------------------------------------------

def test_a_real_world_test_must_cite_its_article_60_plan(api):
    cid, x = complete_cycle(api)
    body = {"measure_id": x["ux"]["id"], "metric": "m", "metric_kind": "estimate", "comparator": ">=", "threshold": 1, "confidence": 0.95, "setting": "real_world"}
    assert api.status("POST", f"/v1/cycles/{cid}/test-plans", body) == 422
    assert api.status("POST", f"/v1/cycles/{cid}/test-plans", {**body, "art60_ref": "rwt-plan-2026-04"}) == 201


def test_the_bound_must_pass_not_the_point_estimate(api):
    cid, x = complete_cycle(api)
    p = plan(api, cid, x["fix"]["id"], "age_selection_ratio", "estimate", ">=", 0.8, 0.95)
    result(api, cid, p["id"], estimate=0.86, bound=0.78, sample_size=300)
    found = [g for g in api.gaps(cid) if g["clause"] == "9(8)"]
    assert len(found) == 1 and "0.7800" in found[0]["detail"]


def test_zero_failures_is_not_enough_evidence_without_enough_trials(api):
    cid, x = complete_cycle(api)
    p = plan(api, cid, x["ux"]["id"], "share_without_review_q4", "proportion", "<=", 0.01, 0.99)
    r = result(api, cid, p["id"], successes=0, trials=500)
    assert r["estimate"] == 0 and r["bound"] > 0.01
    assert api.clauses(cid) == {"9(8)"}
    r = result(api, cid, p["id"], successes=0, trials=1000)
    assert r["bound"] < 0.01
    assert api.gaps(cid) == []


def test_an_estimate_must_come_with_a_cautious_bound(api):
    cid, x = complete_cycle(api)
    p = plan(api, cid, x["fix"]["id"], "r", "estimate", ">=", 0.8, 0.95)
    path = f"/v1/cycles/{cid}/test-plans/{p['id']}/results"
    assert api.status("POST", path, {"run_ref": "ci:1", "estimate": 0.86, "bound": 0.9, "sample_size": 10}) == 422
    assert api.status("POST", path, {"run_ref": "ci:1", "estimate": 0.86}) == 422
    q = plan(api, cid, x["ux"]["id"], "s", "proportion", "<=", 0.01, 0.99)
    assert api.status("POST", f"/v1/cycles/{cid}/test-plans/{q['id']}/results", {"run_ref": "ci:1", "successes": 5, "trials": 3}) == 422


def test_a_missed_threshold_cannot_be_hidden_by_defining_a_lower_one(api):
    cid, x = complete_cycle(api)
    strict = plan(api, cid, x["fix"]["id"], "age_selection_ratio", "estimate", ">=", 0.9, 0.95)
    result(api, cid, strict["id"], "ci:run/901", estimate=0.86, bound=0.84, sample_size=4000)
    assert api.clauses(cid) == {"9(8)"}

    lax = plan(api, cid, x["fix"]["id"], "age_selection_ratio", "estimate", ">=", 0.8, 0.95)
    result(api, cid, lax["id"], "ci:run/902", estimate=0.86, bound=0.84, sample_size=4000)
    assert api.clauses(cid) == {"9(8)"}, "the failed plan still counts"

    api.post(f"/v1/cycles/{cid}/test-plans/{strict['id']}/withdraw", {"reason": "0.9 predates the four-fifths policy"})
    assert api.gaps(cid) == []
    cyc = api.get(f"/v1/cycles/{cid}")
    assert {"id": strict["id"], "kind": "withdrawn_test", "reason": "0.9 predates the four-fifths policy"} in cyc["attention_items"]


def test_a_withdrawn_plan_takes_no_more_results(api):
    cid, x = complete_cycle(api)
    p = plan(api, cid, x["fix"]["id"])
    api.post(f"/v1/cycles/{cid}/test-plans/{p['id']}/withdraw", {"reason": "wrong metric"})
    assert api.status("POST", f"/v1/cycles/{cid}/test-plans/{p['id']}/results", {"run_ref": "ci:1", "estimate": 1, "bound": 0.9, "sample_size": 5}) == 422


def test_the_latest_result_counts(api):
    cid, x = complete_cycle(api)
    result(api, cid, x["parity"]["id"], "ci:run/990", estimate=0.81, bound=0.79, sample_size=4000)
    assert api.clauses(cid) == {"9(8)"}, "a newer failing run replaces an older passing one"


# 9(9) ----------------------------------------------------------------------

def test_affected_vulnerable_groups_need_a_risk_that_addresses_them(api):
    cid = new_cycle(api)["id"]
    api.put(f"/v1/cycles/{cid}/vulnerable-groups", {"affects_minors": True, "rationale": "Used for apprenticeships"})
    risk(api, cid, "intended_use")
    assert "9(9)" in api.clauses(cid)
    risk(api, cid, "intended_use", 2, 3, title="Under-18s scored on adult work history", affects_vulnerable=True)
    assert "9(9)" not in api.clauses(cid)


def test_a_risk_for_vulnerable_groups_contradicts_an_assessment_of_none(api):
    cid, _ = complete_cycle(api)
    api.put(f"/v1/cycles/{cid}/vulnerable-groups", {"affects_minors": False, "rationale": "Adults only"})
    assert api.clauses(cid) == {"9(9)"}


# what the cycle was checked against ---------------------------------------

def test_a_cycle_checked_against_an_older_catalogue_must_be_rechecked(api, monkeypatch):
    cid, _ = complete_cycle(api)
    monkeypatch.setattr(art9.clauses, "CATALOG_VERSION", "newer-text")
    found = [g for g in api.gaps(cid) if g["clause"] == "9(1)"]
    assert len(found) == 1 and "newer-text" in found[0]["detail"]


def test_a_changed_intended_purpose_reopens_9_2_a(api):
    cid, _ = complete_cycle(api)
    sid = api.get(f"/v1/cycles/{cid}")["system_id"]
    api.put(f"/v1/systems/{sid}/intended-purpose", {"intended_purpose": "rank applicants and set salary offers", "reason": "new feature"})
    found = [g for g in api.gaps(cid) if g["clause"] == "9(2)(a)"]
    assert len(found) == 1 and "intended purpose changed" in found[0]["detail"]


# 9(5)(a) and 9(3): design first, and nothing silently dropped --------------

def test_a_high_risk_handled_without_design_needs_a_reason(api):
    cid, x = complete_cycle(api)
    r = risk(api, cid, "foreseeable_misuse", 3, 3, title="Scores reused for promotion decisions")
    m = api.post(f"/v1/cycles/{cid}/measures", {"kind": "deployer_information", "description": "IFU: not for promotion", "risk_ids": [r["id"]]})
    api.put(f"/v1/cycles/{cid}/measures/{m['id']}/evidence", {"evidence_uri": "doc:ifu-v4"})
    api.put(f"/v1/cycles/{cid}/risks/{r['id']}/residual", {"likelihood": 3, "severity": 3, "justification": "Only deployers can prevent it"})
    assert [g["clause"] for g in api.gaps(cid) if r["id"] in g["detail"]] == ["9(5)(a)"]

    api.patch(f"/v1/cycles/{cid}/risks/{r['id']}", {"design_infeasible_reason": "Use outside the product; only the deployer controls it"})
    assert api.gaps(cid) == []
    items = api.get(f"/v1/cycles/{cid}")["attention_items"]
    assert {"id": r["id"], "kind": "no_design_measure", "reason": "Use outside the product; only the deployer controls it"} in items
    assert {"id": r["id"], "kind": "residual_above_acceptable", "reason": "Only deployers can prevent it"} in items


def test_information_alone_cannot_lower_a_residual(api):
    """A disclaimer is not a mitigation: a lower residual needs a design or mitigation measure, which 9(6) has tested."""
    cid, x = complete_cycle(api)
    r = risk(api, cid, "foreseeable_misuse", 3, 3, title="Scores reused for promotion decisions",
             design_infeasible_reason="Use outside the product")
    m = api.post(f"/v1/cycles/{cid}/measures", {"kind": "deployer_information", "description": "IFU: not for promotion", "risk_ids": [r["id"]]})
    api.put(f"/v1/cycles/{cid}/measures/{m['id']}/evidence", {"evidence_uri": "doc:ifu-v4"})
    api.put(f"/v1/cycles/{cid}/risks/{r['id']}/residual", {"likelihood": 1, "severity": 1})
    found = [g for g in api.gaps(cid) if r["id"] in g["detail"]]
    assert [g["clause"] for g in found] == ["9(5)"] and "below inherent" in found[0]["detail"]

    api.put(f"/v1/cycles/{cid}/measures/{x['ux']['id']}/risks", {"risk_ids": [x["misuse"]["id"], r["id"]]})
    assert api.gaps(cid) == [], "the tested mitigation now stands behind the lower estimate"


def test_a_design_measure_needs_no_reason(api):
    cid, x = complete_cycle(api)
    assert "9(5)(a)" not in api.clauses(cid)
    assert x["bias"]["id"] not in {i["id"] for i in api.get(f"/v1/cycles/{cid}")["attention_items"]}


def test_a_risk_set_aside_under_9_3_must_reach_deployers(api):
    cid, x = complete_cycle(api)
    r = risk(api, cid, "intended_use", 2, 2, title="Labour-market shifts from automated screening")
    api.post(f"/v1/cycles/{cid}/risks/{r['id']}/retire", {"reason": "Societal effect; not mitigable by design", "basis": "outside_9_3"})
    found = [g for g in api.gaps(cid) if g["clause"] == "9(3)"]
    assert len(found) == 1 and r["id"] in found[0]["detail"]
    api.put(f"/v1/cycles/{cid}/measures/{x['info']['id']}/risks", {"risk_ids": [r["id"]]})
    assert api.gaps(cid) == []
