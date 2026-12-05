"""Bad input and repeated corrections: what a typo, a script or an attacker can send.

Each of these was reproduced against the earlier version, where it was accepted or crashed.
"""

import json
import unicodedata

from conftest import ANA, RIA, approve, complete_cycle, new_cycle, new_system, plan, result, risk, signoff_body, submit


def raw(api, method, path, text, who=ANA):
    """Send a body exactly as written, for numbers JSON encoders will not produce."""
    return api.c.request(method, path, content=text.encode(), headers={**who.headers(), "Content-Type": "application/json"})


def snapshot(api, cid):
    cyc = api.get(f"/v1/cycles/{cid}")
    return cyc["content_hash"], len(api.get("/v1/audit/events"))


# corrections that must not corrupt or partly apply ---------------------------------

def test_an_explicit_null_cannot_blank_a_required_field(api):
    cid, x = complete_cycle(api)
    before = snapshot(api, cid)
    for field in ["title", "harms", "context", "likelihood", "severity", "affects_vulnerable"]:
        assert api.status("PATCH", f"/v1/cycles/{cid}/risks/{x['bias']['id']}", {field: None}) == 422, field
    assert snapshot(api, cid) == before
    assert api.status("POST", f"/v1/cycles/{cid}/submit") == 200, "the cycle still works"


def test_a_refused_correction_changes_nothing_and_logs_nothing(api):
    cid, x = complete_cycle(api)
    before = snapshot(api, cid)
    change = {"title": "CHANGED", "likelihood": 1, "context": "post_market"}  # post-market needs a source_ref
    assert api.status("PATCH", f"/v1/cycles/{cid}/risks/{x['bias']['id']}", change) == 422
    assert snapshot(api, cid) == before
    assert api.get(f"/v1/cycles/{cid}")["risks"][0]["title"] == x["bias"]["title"]


def test_retired_withdrawn_and_voided_are_final(api):
    cid, x = complete_cycle(api)
    r = risk(api, cid, "intended_use", title="Cannot be mitigated by us")
    base = f"/v1/cycles/{cid}"
    api.post(f"{base}/risks/{r['id']}/retire", {"reason": "Only deployers can act", "basis": "outside_9_3"})
    assert api.status("POST", f"{base}/risks/{r['id']}/retire", {"reason": "oops", "basis": "duplicate"}) == 409
    assert "9(3)" in api.clauses(cid), "the duty to tell deployers was not erased"
    assert api.status("PUT", f"{base}/risks/{r['id']}/residual", {"likelihood": 1, "severity": 1}) == 409

    res = result(api, cid, x["parity"]["id"], "ci:run/900", estimate=0.9, bound=0.85, sample_size=4000)
    api.post(f"{base}/test-results/{res['id']}/void", {"reason": "wrong dataset"})
    assert api.status("POST", f"{base}/test-results/{res['id']}/void", {"reason": "nicer reason"}) == 409
    api.post(f"{base}/test-plans/{x['parity']['id']}/withdraw", {"reason": "metric replaced"})
    assert api.status("POST", f"{base}/test-plans/{x['parity']['id']}/withdraw", {"reason": "other"}) == 409
    reasons = {i["id"]: i["reason"] for i in api.get(base)["attention_items"]}
    assert (reasons[r["id"]], reasons[res["id"]], reasons[x["parity"]["id"]]) == ("Only deployers can act", "wrong dataset", "metric replaced")


# ways out of ordinary mistakes --------------------------------------------------------

def test_a_cycle_overtaken_by_a_new_purpose_is_abandoned_and_a_new_one_opened(api):
    cid, _ = complete_cycle(api)
    sid = api.get(f"/v1/cycles/{cid}")["system_id"]
    api.put(f"/v1/systems/{sid}/intended-purpose", {"intended_purpose": "rank and set salaries", "reason": "new feature"})
    assert api.status("POST", f"/v1/systems/{sid}/cycles", {"trigger": "substantial_modification", "system_version": "3.0"}) == 409
    assert api.status("POST", f"/v1/cycles/{cid}/abandon", {"reason": " "}) == 422
    done = api.post(f"/v1/cycles/{cid}/abandon", {"reason": "Purpose changed; reassessing in a new cycle"})
    assert done["state"] == "abandoned"
    assert api.status("POST", f"/v1/cycles/{cid}/risks", {"title": "x", "harms": ["safety"], "context": "intended_use",
                                                          "likelihood": 1, "severity": 1}) == 409
    new = api.post(f"/v1/systems/{sid}/cycles", {"trigger": "substantial_modification", "system_version": "3.0"})
    assert new["intended_purpose"] == "rank and set salaries"


def test_a_submitted_cycle_is_recalled_before_it_can_be_abandoned(api):
    cid, _ = complete_cycle(api)
    submit(api, cid)
    assert api.status("POST", f"/v1/cycles/{cid}/abandon", {"reason": "x"}) == 409
    approve_body = signoff_body(api.get(f"/v1/cycles/{cid}"))
    assert api.call("POST", f"/v1/cycles/{cid}/signoff", approve_body, RIA).status_code == 200


def test_a_measure_added_by_mistake_is_withdrawn_and_the_signer_sees_it(api):
    cid, x = complete_cycle(api)
    m = api.post(f"/v1/cycles/{cid}/measures", {"kind": "design", "description": "Added to the wrong cycle", "risk_ids": []})
    assert {"9(2)(d)", "9(1)", "9(6)"} <= api.clauses(cid)
    plan(api, cid, m["id"], "auc", "estimate", ">=", 0.9, 0.95)
    assert "9(8)" in api.clauses(cid), "its plan has no result yet"
    api.post(f"/v1/cycles/{cid}/measures/{m['id']}/withdraw", {"reason": "Belongs to the credit model"})
    assert api.gaps(cid) == []
    base = f"/v1/cycles/{cid}/measures/{m['id']}"
    assert api.status("PUT", f"{base}/evidence", {"evidence_uri": "git:x"}) == 409
    assert api.status("PUT", f"{base}/risks", {"risk_ids": [x["bias"]["id"]]}) == 409
    assert api.status("POST", f"{base}/withdraw", {"reason": "again"}) == 409
    items = api.get(f"/v1/cycles/{cid}")["attention_items"]
    assert {"id": m["id"], "kind": "withdrawn_measure", "reason": "Belongs to the credit model"} in items


def test_withdrawing_the_only_tested_measure_reopens_the_gate(api):
    cid, x = complete_cycle(api)
    api.post(f"/v1/cycles/{cid}/measures/{x['fix']['id']}/withdraw", {"reason": "Reweighing dropped"})
    assert {"9(2)(d)", "9(5)(a)"} <= api.clauses(cid), "the bias risk lost its design measure"


# numbers ------------------------------------------------------------------------------

def test_numbers_must_be_finite(api):
    cid, x = complete_cycle(api)
    before = snapshot(api, cid)
    plans = f"/v1/cycles/{cid}/test-plans"
    body = '{"measure_id": "%s", "metric": "m", "metric_kind": "estimate", "comparator": ">=", "threshold": %s, "confidence": 0.95}'
    for bad in ["-Infinity", "NaN", "1e999"]:
        assert raw(api, "POST", plans, body % (x["fix"]["id"], bad)).status_code == 422, bad
    results = f"{plans}/{x['parity']['id']}/results"
    for bad in ['"estimate": Infinity, "bound": Infinity', '"estimate": 0.9, "bound": -Infinity', '"estimate": NaN, "bound": 0.8']:
        assert raw(api, "POST", results, '{"run_ref": "ci", %s, "sample_size": 10}' % bad).status_code == 422, bad
    assert raw(api, "POST", results, '{"run_ref": "ci", "successes": 0, "trials": 1%s}' % ("0" * 400)).status_code == 422
    assert snapshot(api, cid) == before


def test_the_test_gate_cannot_be_made_trivial(api):
    cid, x = complete_cycle(api)
    m = x["fix"]["id"]
    assert api.status("POST", f"/v1/cycles/{cid}/test-plans", {"measure_id": m, "metric": "m", "metric_kind": "proportion",
                                                                "comparator": ">=", "threshold": -5, "confidence": 0.95}) == 422
    assert api.status("POST", f"/v1/cycles/{cid}/test-plans", {"measure_id": m, "metric": "m", "metric_kind": "proportion",
                                                                "comparator": "<=", "threshold": 7.5, "confidence": 0.95}) == 422
    assert api.status("PUT", "/v1/policy", {"acceptable_score": 6, "review_interval_days": 365, "min_confidence": 0.5}, RIA) == 422
    for c in (0.5, 0.8):  # z = 0 at 0.5 makes the bound the estimate; 0.8 is below the policy's 0.9
        assert api.status("POST", f"/v1/cycles/{cid}/test-plans", {"measure_id": m, "metric": "m", "metric_kind": "estimate",
                                                                    "comparator": ">=", "threshold": 0.8, "confidence": c}) == 422, c


def test_integers_and_booleans_are_not_guessed(api):
    cid = new_cycle(api)["id"]
    base = {"title": "x", "harms": ["safety"], "context": "intended_use", "likelihood": 2, "severity": 2}
    for bad in [{"likelihood": True}, {"likelihood": "3"}, {"severity": 2.0}, {"affects_vulnerable": "yes"}]:
        assert api.status("POST", f"/v1/cycles/{cid}/risks", {**base, **bad}) == 422, bad


# text ------------------------------------------------------------------------------

def test_blank_text_satisfies_nothing(api):
    sid = new_system(api)
    assert api.status("POST", f"/v1/systems/{sid}/cycles", {"trigger": "post_market_signal", "trigger_ref": " ", "system_version": "1"}) == 422
    assert api.status("POST", f"/v1/systems/{sid}/cycles", {"trigger": "initial", "system_version": "  "}) == 422
    cid, x = complete_cycle(api)
    r = x["misuse"]["id"]
    for path, body in [
        (f"/v1/cycles/{cid}/risks", {"title": " ", "harms": ["safety"], "context": "intended_use", "likelihood": 1, "severity": 1}),
        (f"/v1/cycles/{cid}/risks", {"title": "t", "harms": ["safety"], "context": "post_market", "source_ref": "\t", "likelihood": 1, "severity": 1}),
        (f"/v1/cycles/{cid}/measures", {"kind": "deployer_information", "description": "\n"}),
        (f"/v1/cycles/{cid}/vulnerable-groups", {"affects_minors": False, "rationale": " "}),
    ]:
        assert api.status("POST" if "groups" not in path else "PUT", path, body) == 422, path
    for method, path, body in [
        ("PATCH", f"/v1/cycles/{cid}/risks/{r}", {"design_infeasible_reason": " "}),
        ("PUT", f"/v1/cycles/{cid}/risks/{r}/residual", {"likelihood": 1, "severity": 4, "justification": " "}),
        ("PUT", f"/v1/cycles/{cid}/measures/{x['info']['id']}/evidence", {"evidence_uri": " "}),
    ]:
        assert api.status(method, path, body) == 422, path
    sub = submit(api, cid)
    assert api.status("POST", f"/v1/cycles/{cid}/signoff", signoff_body(sub, rationale=" \t "), RIA) == 422
    approve_ok = api.call("POST", f"/v1/cycles/{cid}/signoff", signoff_body(sub), RIA)
    assert approve_ok.status_code == 200
    assert api.status("POST", f"/v1/systems/{approve_ok.json()['system_id']}/releases", {"version": " "}) == 422


def test_text_is_normalised_and_control_characters_refused(api):
    cid = new_cycle(api)["id"]
    decomposed = unicodedata.normalize("NFD", "Bewerberinnen benachteiligt (Gewichtung über Alter)")
    r = risk(api, cid, title=f"  {decomposed}  ")
    assert r["title"] == unicodedata.normalize("NFC", decomposed.strip())
    for bad in ["nul\x00byte", "bell\x07"]:
        assert api.status("POST", f"/v1/cycles/{cid}/risks", {"title": bad, "harms": ["safety"], "context": "intended_use",
                                                              "likelihood": 1, "severity": 1}) == 422, repr(bad)


def test_sizes_are_bounded(api):
    cid, x = complete_cycle(api)
    big = {"title": "x" * 5_000_000, "harms": ["safety"], "context": "intended_use", "likelihood": 1, "severity": 1}
    assert api.status("POST", f"/v1/cycles/{cid}/risks", big) == 422
    assert api.status("PUT", f"/v1/cycles/{cid}/measures/{x['fix']['id']}/risks", {"risk_ids": [x["bias"]["id"]] * 100_000}) == 422


def test_duplicates_are_stored_once(api):
    cid, x = complete_cycle(api)
    r = risk(api, cid, harms=["safety", "safety", "health"])
    assert r["harms"] == ["safety", "health"]
    m = api.put(f"/v1/cycles/{cid}/measures/{x['fix']['id']}/risks", {"risk_ids": [x["bias"]["id"], x["bias"]["id"]]})
    assert m["risk_ids"] == [x["bias"]["id"]]


# what the signer's hash binds -------------------------------------------------------------

def test_a_reviewed_hash_binds_one_cycle(api):
    """Two cycles with the same content still have different hashes, so approving one cannot approve the other."""
    a, _ = complete_cycle(api)
    b, _ = complete_cycle(api)
    ha, hb = (submit(api, c)["content_hash"] for c in (a, b))
    assert ha != hb
    body = signoff_body(api.get(f"/v1/cycles/{b}"))
    assert api.call("POST", f"/v1/cycles/{b}/signoff", {**body, "reviewed_hash": ha}, RIA).status_code == 409


def test_the_content_hash_moves_with_every_judged_field(api):
    cid, x = complete_cycle(api)
    seen = {api.get(f"/v1/cycles/{cid}")["content_hash"]}
    base = f"/v1/cycles/{cid}"
    for method, path, body in [
        ("PATCH", f"{base}/risks/{x['bias']['id']}", {"title": "Ranks women lower for engineering roles"}),
        ("PATCH", f"{base}/risks/{x['bias']['id']}", {"affects_vulnerable": True}),
        ("PUT", f"{base}/measures/{x['fix']['id']}/evidence", {"evidence_uri": "git:abc124"}),
        ("PUT", f"{base}/vulnerable-groups", {"affects_minors": False, "other_groups": ["older applicants"], "rationale": "Adults only"}),
        ("POST", f"{base}/test-plans/{x['parity']['id']}/results", {"run_ref": "ci:run/9", "estimate": 0.87, "bound": 0.83, "sample_size": 4000}),
    ]:
        assert api.status(method, path, body) in (200, 201), path
        h = api.get(base)["content_hash"]
        assert h not in seen, path
        seen.add(h)


def test_release_versions_match_exactly(api):
    cid, _ = complete_cycle(api)
    approve(api, cid)
    sid = api.get(f"/v1/cycles/{cid}")["system_id"]
    for near in ["2.3.0 x", "v2.3.0", "２.３.０"]:
        assert api.status("POST", f"/v1/systems/{sid}/releases", {"version": near}) == 409, near
    assert api.status("POST", f"/v1/systems/{sid}/releases", {"version": "2.3.0"}) == 201


def test_a_release_stays_possible_while_a_new_cycle_is_open(api):
    """The approved cycle remains the current assessment until a new one is approved; the status shows the open one."""
    cid, _ = complete_cycle(api)
    approve(api, cid)
    sid = api.get(f"/v1/cycles/{cid}")["system_id"]
    new = api.post(f"/v1/systems/{sid}/cycles", {"trigger": "post_market_signal", "trigger_ref": "pms-7", "system_version": "2.3.0"})
    st = api.get(f"/v1/systems/{sid}/status")
    assert (st["open_cycle"], st["release_ready"]) == (new["id"], True)
    assert api.status("POST", f"/v1/systems/{sid}/releases", {"version": "2.3.0"}) == 201


def test_reviews_cannot_be_set_to_zero_or_the_past(api):
    cid, _ = complete_cycle(api)
    sub = submit(api, cid)
    for days in (0, -3):
        assert api.call("POST", f"/v1/cycles/{cid}/signoff", signoff_body(sub, review_within_days=days), RIA).status_code == 422
    json.dumps(sub)  # the view is plain JSON


def test_a_write_that_fails_halfway_leaves_nothing_behind(monkeypatch, svc, api):
    """If the audit write fails after the change is made, the change goes too: no unlogged edits."""
    from art9.audit import AuditLog
    from art9.service import Ctx
    from art9.store import PgAudit

    cid, x = complete_cycle(api)
    before = snapshot(api, cid)

    def broken(self, **kw):
        raise OSError("audit storage unavailable")

    monkeypatch.setattr(AuditLog, "append", broken)
    monkeypatch.setattr(PgAudit, "append", broken)
    try:
        svc.set_residual(Ctx("acme", "ana", "preparer"), cid, x["bias"]["id"], 1, 1, None)
        raise AssertionError("the write went through without its audit event")
    except OSError:
        pass
    monkeypatch.undo()
    assert snapshot(api, cid) == before
