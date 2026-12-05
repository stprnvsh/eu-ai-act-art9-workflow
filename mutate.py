"""Break each rule and check that the test written for it goes red.

A test only counts once it has failed for the right reason: each mutation removes one
rule, and the named test must then fail on an assertion (an error in setup does not
count). Run: uv run python mutate.py
"""

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).parent
G, C, S, L, X, P = (f"tests/test_{n}.py::" for n in ("gates", "corrections", "signoff", "lifecycle", "security", "postgres"))
WF, SV, MD, API, AU, SQL = "art9/workflow.py", "art9/service.py", "art9/model.py", "art9/api.py", "art9/audit.py", "schema.sql"

MUTATIONS = [
    # (rule, file, original, mutated, test that must fail)
    # --- Article 9 gates ---
    ("9(2)(a) intended-use risk required", WF, "if not any(r.context == Context.INTENDED_USE for r in risks):", "if False:",
     G + "test_an_empty_cycle_lists_the_open_paragraphs_in_the_official_wording"),
    ("9(2)(a) a changed purpose reopens the cycle", WF, "if current_purpose is not None and current_purpose != c.intended_purpose:", "if False:",
     G + "test_a_changed_intended_purpose_reopens_9_2_a"),
    ("9(2)(b) misuse risk required", WF, "if not any(r.context == Context.FORESEEABLE_MISUSE for r in risks):", "if False:",
     G + "test_submission_is_refused_while_paragraphs_are_open"),
    ("9(2)(c) the risk must cite that signal", WF, "r.context == Context.POST_MARKET and r.source_ref == c.trigger_ref", "r.context == Context.POST_MARKET",
     G + "test_a_post_market_cycle_needs_a_risk_citing_that_signal"),
    ("9(2)(c) a post-market cycle names its signal", SV, "if trigger == Trigger.POST_MARKET_SIGNAL and not trigger_ref:", "if False:",
     G + "test_a_post_market_cycle_must_name_its_signal"),
    ("9(2)(c) a post-market risk cites its record", SV, "if r.context == Context.POST_MARKET and not r.source_ref:", "if False:",
     G + "test_a_post_market_risk_must_cite_its_record"),
    ("9(2)(d) a high risk needs a measure", WF, "if r.score > acceptable and r.id not in covered:", "if False:",
     G + "test_a_risk_above_the_acceptance_score_needs_a_measure"),
    ("9(2)(d) only risks above the acceptance score need one", WF, "if r.score > acceptable and r.id not in covered:", "if r.id not in covered:",
     G + "test_a_risk_within_the_acceptance_score_needs_no_measure"),
    ("9(2)(d) a measure addresses an active risk", WF, "if m.kind != MeasureKind.DEPLOYER_INFORMATION and not active_ids.intersection(m.risk_ids):", "if False:",
     G + "test_a_measure_must_address_an_active_risk"),
    ("9(5)(a) design first, or a reason", WF, "if r.score > acceptable and not designed and not r.design_infeasible_reason:", "if False:",
     G + "test_a_high_risk_handled_without_design_needs_a_reason"),
    ("9(5)(a) the reason reaches the signer", MD, "            if r.design_infeasible_reason:\n", "            if False:\n",
     G + "test_a_high_risk_handled_without_design_needs_a_reason"),
    ("9(5) every risk has a residual estimate", WF, 'out.append(Gap("9(5)", f"risk {r.id}: residual risk not estimated"))', "pass",
     G + "test_every_risk_needs_a_residual_estimate"),
    ("9(5) a residual above acceptable needs justification", WF, "elif r.residual_score > acceptable and not r.residual_justification:", "elif False:",
     G + "test_a_residual_above_the_acceptance_score_needs_a_justification"),
    ("9(5) residual cannot exceed inherent", SV, "if likelihood * severity > r.score:", "if False:",
     G + "test_residual_risk_cannot_exceed_inherent_risk"),
    ("9(3) set-aside risks reach deployers", WF, "if r.retired_basis == RetireBasis.OUTSIDE_9_3 and r.id not in told:", "if False:",
     G + "test_a_risk_set_aside_under_9_3_must_reach_deployers"),
    ("9(5)(c) deployer information required", WF, "if not any(m.kind == MeasureKind.DEPLOYER_INFORMATION for m in measures):", "if False:",
     G + "test_deployer_information_is_required"),
    ("9(1) a measure needs evidence", WF, "if not m.evidence_uri:", "if False:", G + "test_a_measure_needs_evidence_and_a_test"),
    ("9(6) a measure needs a test", WF, "if m.kind != MeasureKind.DEPLOYER_INFORMATION and not any(p.measure_id == m.id for p in live_plans):", "if False:",
     G + "test_a_measure_needs_evidence_and_a_test"),
    ("9(7) a real-world test cites Article 60", SV, "if setting == Setting.REAL_WORLD and not art60_ref:", "if False:",
     G + "test_a_real_world_test_must_cite_its_article_60_plan"),
    ("9(8) the bound must pass, not the estimate", MD, "return self.bound >= plan.threshold", "return self.estimate >= plan.threshold",
     G + "test_the_bound_must_pass_not_the_point_estimate"),
    ("9(8) the server computes the Wilson bound", MD, "return centre - half if comparator == Comparator.GTE else centre + half", "return p",
     G + "test_zero_failures_is_not_enough_evidence_without_enough_trials"),
    ("9(8) the bound sits on the cautious side", SV, "if not conservative:", "if False:",
     G + "test_an_estimate_must_come_with_a_cautious_bound"),
    ("9(8) a failed result is a gap", WF, "elif not res.passes(p):", "elif False:", G + "test_a_missed_threshold_cannot_be_hidden_by_defining_a_lower_one"),
    ("9(8) a lower threshold does not hide a failed one", WF,
     "live_plans = [p for p in c.plans.values() if p.withdrawn_reason is None]",
     "live_plans = list({p.measure_id: p for p in c.plans.values() if p.withdrawn_reason is None}.values())",
     G + "test_a_missed_threshold_cannot_be_hidden_by_defining_a_lower_one"),
    ("9(8) only a withdrawal clears a failed plan", WF,
     "live_plans = [p for p in c.plans.values() if p.withdrawn_reason is None]", "live_plans = list(c.plans.values())",
     G + "test_a_missed_threshold_cannot_be_hidden_by_defining_a_lower_one"),
    ("9(8) a withdrawn plan takes no results", SV, "if p.withdrawn_reason is not None:\n            raise Invalid(f\"test plan {plan_id} was withdrawn\")",
     "if False:\n            pass", G + "test_a_withdrawn_plan_takes_no_more_results"),
    ("9(8) the latest result counts", MD, "return max(found, key=lambda r: r.recorded_at) if found else None",
     "return min(found, key=lambda r: r.recorded_at) if found else None", G + "test_the_latest_result_counts"),
    ("9(9) affected groups need a risk", WF, "if affected and not flagged:", "if False:", G + "test_affected_vulnerable_groups_need_a_risk_that_addresses_them"),
    ("9(9) a contradiction is flagged", WF, "if flagged and not affected:", "if False:", G + "test_a_risk_for_vulnerable_groups_contradicts_an_assessment_of_none"),
    ("9(1) checked against the current catalogue", WF, "if c.catalog_version != clauses.CATALOG_VERSION:", "if False:",
     G + "test_a_cycle_checked_against_an_older_catalogue_must_be_rechecked"),
    ("acceptance criteria come from the cycle", WF, "acceptable = c.policy.acceptable_score", "acceptable = 6",
     L + "test_acceptance_criteria_belong_to_risk_owners_and_open_cycles_keep_theirs"),
    # --- correcting mistakes ---
    ("a changed score clears the residual", SV, "r.residual_likelihood = r.residual_severity = r.residual_justification = None", "pass",
     C + "test_changing_likelihood_or_severity_clears_the_residual_estimate"),
    ("unknown fields are refused", API, 'model_config = ConfigDict(extra="forbid")', 'model_config = ConfigDict(extra="ignore")',
     C + "test_a_risk_cannot_be_given_unknown_fields_or_edited_once_retired"),
    ("a retired risk cannot be edited", SV, "if not r.active:\n            raise Invalid", "if False:\n            raise Invalid",
     C + "test_a_risk_cannot_be_given_unknown_fields_or_edited_once_retired"),
    ("retired risks leave the gates", MD, "return [r for r in self.risks.values() if r.active]", "return list(self.risks.values())",
     C + "test_a_risk_entered_by_mistake_is_retired_not_deleted"),
    ("retired risks reach the signer", MD, 'items.append({"id": r.id, "kind": f"retired_risk:{r.retired_basis}", "reason": r.retired_reason})', "pass",
     C + "test_a_risk_entered_by_mistake_is_retired_not_deleted"),
    ("relinking checks the risks", SV, "m = self._get(c.measures, measure_id)\n        self._check_links(c, risk_ids)",
     "m = self._get(c.measures, measure_id)", C + "test_a_measure_cannot_link_to_a_risk_outside_its_cycle"),
    ("voided results leave the gates", MD, "if r.plan_id == plan_id and r.voided_reason is None", "if r.plan_id == plan_id",
     C + "test_a_result_recorded_by_mistake_is_voided_not_deleted"),
    ("a submitted cycle is locked", WF, "if c.state not in EDITABLE:", "if False:", C + "test_a_submitted_cycle_cannot_be_edited_but_can_be_recalled"),
    ("only a submitted cycle can be recalled", WF, 'if c.state != State.SUBMITTED:\n        raise Locked(f"cycle {c.id} is {c.state}, not submitted")\n    if not reason',
     "if False:\n        pass\n    if not reason", C + "test_a_submitted_cycle_cannot_be_edited_but_can_be_recalled"),
    ("one open cycle per system", SV, "if busy:", "if False:", C + "test_a_system_has_one_open_cycle_at_a_time"),
    # --- sign-off ---
    ("only a risk owner signs", WF, 'if role != "risk_owner":', "if False:", S + "test_only_a_risk_owner_signs"),
    ("four eyes", WF, "if actor in contributors:", "if False:", S + "test_nobody_who_worked_on_the_cycle_signs_it"),
    ("contributors come from the trail", AU, 'e.payload.get("cycle_id") == cycle_id and e.action != "signoff"',
     'e.payload.get("cycle_id") == cycle_id and e.action in {"create", "residual", "update"}', S + "test_whoever_opened_or_recalled_the_cycle_is_a_contributor"),
    ("the signer names the version reviewed", WF, "if reviewed_hash != c.content_hash():", "if False:", S + "test_the_signer_names_the_exact_version_reviewed"),
    ("only a submitted cycle is signed", WF, "if c.state != State.SUBMITTED:\n        raise Locked(f\"cycle {c.id} is {c.state}, not submitted\")\n    if actor",
     "if False:\n        pass\n    if actor", S + "test_only_a_submitted_cycle_can_be_signed_and_only_once"),
    ("every exception is acknowledged", WF, "if missing:\n            raise Invalid(f\"acknowledge", "if False:\n            raise Invalid(f\"acknowledge",
     S + "test_accepting_requires_acknowledging_every_exception"),
    ("withdrawn tests reach the signer", MD, 'items.append({"id": p.id, "kind": "withdrawn_test", "reason": p.withdrawn_reason})', "pass",
     S + "test_accepting_requires_acknowledging_every_exception"),
    ("the signer attests", WF, "if unattested:", "if False:", S + "test_accepting_requires_the_signer_attestations"),
    ("a rationale is required", WF, 'if decision not in {"accept", "reject"} or not rationale.strip():', "if False:",
     S + "test_a_rationale_is_required"),
    ("gaps are rechecked at acceptance", WF, "if still_open:\n            raise GateFailed(still_open)", "if False:\n            pass",
     S + "test_acceptance_rechecks_gaps_that_arise_after_submission"),
    ("a review cannot be pushed later", WF, "not 0 < review_within_days <= c.policy.review_interval_days", "not 0 < review_within_days",
     S + "test_an_earlier_review_can_be_set_but_not_a_later_one"),
    ("approval sets the review date", WF, "c.review_due = now + timedelta(days=review_within_days or c.policy.review_interval_days)",
     "c.review_due = now + timedelta(days=3650)", S + "test_a_second_person_approves_and_the_review_date_is_set"),
    # --- lifecycle ---
    ("a new approval supersedes the old one", SV, "other.state = State.SUPERSEDED", "pass", L + "test_an_approved_cycle_is_locked_and_the_next_one_supersedes_it"),
    ("release needs a ready system", SV, 'if not st["release_ready"]:', "if False:", L + "test_an_overdue_review_blocks_release_until_a_new_cycle_is_approved"),
    ("release version matches the assessed one", SV, 'if version != st["approved_version"]:', "if False:",
     L + "test_a_system_is_released_only_on_a_current_approved_cycle_for_that_version"),
    ("an overdue review blocks release", SV, "if self.clock() > approved.review_due:", "if False:", L + "test_an_overdue_review_blocks_release_until_a_new_cycle_is_approved"),
    ("a new purpose blocks release", SV, "if approved.intended_purpose != s.intended_purpose:", "if False:",
     L + "test_a_new_intended_purpose_blocks_release_until_reassessed"),
    ("a new cycle takes the current purpose", SV, "clauses.CATALOG_VERSION, s.intended_purpose, system_version", "clauses.CATALOG_VERSION, 'rank job applicants for interview', system_version",
     L + "test_a_new_intended_purpose_blocks_release_until_reassessed"),
    ("only risk owners set acceptance criteria", SV, 'if ctx.role != "risk_owner":\n            raise Forbidden("only a risk owner can set', 'if False:\n            raise Forbidden("only a risk owner can set',
     L + "test_acceptance_criteria_belong_to_risk_owners_and_open_cycles_keep_theirs"),
    # --- security ---
    ("tenant scoping", SV, "c = self._t(ctx).cycles.get(cycle_id)",
     "c = next((t.cycles[cycle_id] for t in self._tenants.values() if cycle_id in t.cycles), None)", X + "test_another_tenant_finds_nothing"),
    ("identity is required", API, "if not (x_tenant and x_user and x_role in ROLES):", "if not x_tenant:", X + "test_a_request_without_a_valid_identity_is_refused"),
    ("auditors are read-only", SV, 'if ctx.role == "auditor":', "if False:", X + "test_auditors_read_everything_and_change_nothing"),
    ("every write is logged", SV, "        self._t(ctx).audit.append(\n", "        return\n        self._t(ctx).audit.append(\n",
     X + "test_every_write_is_in_the_trail_and_reads_are_not"),
    ("ids are random", SV, 'return f"{prefix}-{uuid.uuid4().hex[:10]}"', 'return f"{prefix}-{uuid.uuid4().int % 100000}"', X + "test_ids_reveal_nothing_about_other_tenants"),
    ("the audit hash covers the event", AU, " or _hash(e.body()) != e.hash", "", X + "test_the_audit_chain_detects_an_edited_or_deleted_event"),
    # --- PostgreSQL ---
    ("RLS enabled", SQL, "EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);", "", P + "test_a_tenant_sees_only_its_own_rows"),
    ("RLS fails closed", SQL, "USING (tenant_id = current_setting('app.tenant_id', true))",
     "USING (current_setting('app.tenant_id', true) IS NULL OR tenant_id = current_setting('app.tenant_id', true))", P + "test_no_tenant_set_means_no_rows"),
    ("RLS checks writes", SQL, "WITH CHECK (tenant_id = current_setting('app.tenant_id', true))$p$", "WITH CHECK (true)$p$",
     P + "test_a_tenant_cannot_write_into_another_tenant"),
    ("tenant foreign keys", SQL, "  FOREIGN KEY (tenant_id, cycle_id) REFERENCES cycle (tenant_id, id),\n  CHECK (context",
     "  CHECK (context", P + "test_a_row_cannot_reference_another_tenants_row"),
    ("links stay inside one cycle", SQL, "FOREIGN KEY (tenant_id, cycle_id, risk_id) REFERENCES risk (tenant_id, cycle_id, id)",
     "FOREIGN KEY (tenant_id, risk_id) REFERENCES risk (tenant_id, id)", P + "test_a_measure_cannot_link_a_risk_from_another_cycle"),
    ("residual cannot exceed inherent (db)", SQL, "CHECK (residual_likelihood IS NULL OR residual_likelihood * residual_severity <= likelihood * severity),",
     "", P + "test_residual_risk_cannot_exceed_inherent_risk"),
    ("real-world tests cite Article 60 (db)", SQL, "CHECK (setting <> 'real_world' OR art60_ref IS NOT NULL)  -- 9(7)", "CHECK (true)",
     P + "test_a_real_world_test_cites_its_article_60_plan"),
    ("one open cycle per system (db)", SQL, "CREATE UNIQUE INDEX one_open_cycle_per_system", "CREATE INDEX one_open_cycle_per_system",
     P + "test_one_open_cycle_per_system"),
    ("content is never deleted", SQL, "  IF TG_OP = 'DELETE' THEN\n    RAISE EXCEPTION '% rows are never deleted", "  IF FALSE THEN\n    RAISE EXCEPTION '% rows are never deleted",
     P + "test_cycle_content_is_never_deleted"),
    ("tested thresholds are frozen", SQL, "CREATE TRIGGER test_plan_frozen BEFORE UPDATE", "CREATE TRIGGER test_plan_frozen BEFORE DELETE",
     P + "test_a_tested_threshold_cannot_be_lowered_only_withdrawn"),
    ("results can only be voided", SQL, "CREATE TRIGGER test_result_void_only BEFORE UPDATE", "CREATE TRIGGER test_result_void_only BEFORE DELETE",
     P + "test_a_result_can_only_be_voided_once_with_a_reason"),
    ("audit trail append-only", SQL, "BEFORE UPDATE OR DELETE ON audit_event FOR EACH ROW", "BEFORE UPDATE OR DELETE ON release FOR EACH ROW",
     P + "test_the_audit_trail_signoffs_and_releases_cannot_be_changed"),
    ("sign-offs append-only", SQL, "BEFORE UPDATE OR DELETE ON signoff FOR EACH ROW", "BEFORE UPDATE OR DELETE ON release FOR EACH ROW",
     P + "test_the_audit_trail_signoffs_and_releases_cannot_be_changed"),
    ("the chain cannot fork", SQL, "UNIQUE (tenant_id, prev_hash)", "CHECK (true)", P + "test_the_audit_chain_cannot_fork"),
    ("submitted content is locked", SQL, "  IF st NOT IN ('draft', 'changes_requested') THEN\n    RAISE EXCEPTION 'cycle % is %: its content is locked', row_.cycle_id",
     "  IF FALSE THEN\n    RAISE EXCEPTION 'cycle % is %: its content is locked', row_.cycle_id", P + "test_a_submitted_cycle_is_locked"),
    ("the 9(9) assessment is locked too", SQL, "IF OLD.state NOT IN ('draft', 'changes_requested') AND NEW.vulnerable IS DISTINCT FROM OLD.vulnerable THEN",
     "IF FALSE THEN", P + "test_a_submitted_cycle_is_locked"),
    ("state moves along the workflow", SQL, "('draft', 'submitted'), ('changes_requested', 'submitted'), ('submitted', 'draft'),",
     "('draft', 'submitted'), ('changes_requested', 'submitted'), ('submitted', 'draft'), ('draft', 'approved'), ('approved', 'draft'),",
     P + "test_the_cycle_moves_only_along_the_workflow"),
    ("a cycle keeps what it opened with", SQL, "    RAISE EXCEPTION 'cycle % keeps what it was opened with', OLD.id;", "    NULL;",
     P + "test_a_cycle_keeps_what_it_was_opened_with"),
    ("a release needs an approved cycle (db)", SQL, "CREATE TRIGGER release_needs_approval BEFORE INSERT", "CREATE TRIGGER release_needs_approval BEFORE DELETE",
     P + "test_a_release_needs_an_approved_cycle_for_that_version"),
]


def main() -> int:
    survived = []
    for rule, rel, old, new, test in MUTATIONS:
        path = ROOT / rel
        src = path.read_text()
        assert src.count(old) == 1, f"{rule}: pattern found {src.count(old)} times in {rel}"
        path.write_text(src.replace(old, new))
        try:
            r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:warnings", "-p", "no:cacheprovider", test],
                               cwd=ROOT, capture_output=True, text=True)
        finally:
            path.write_text(src)
        last = (r.stdout.strip().splitlines() or [""])[-1]
        red = r.returncode == 1 and " failed" in last and " error" not in last
        print(f"{'RED     ' if red else 'SURVIVED'}  {rule}  ->  {test.split('::')[1]}" + ("" if red else f"   [{last}]"))
        if not red:
            survived.append(rule)
    print(f"\n{len(MUTATIONS) - len(survived)}/{len(MUTATIONS)} mutations caught")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
