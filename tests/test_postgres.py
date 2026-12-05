"""schema.sql against a real PostgreSQL: what must hold whoever connects.

Runs against the local server through psql in a throwaway database and role, as a
non-owner role so row-level security applies; skipped when no server is reachable.
"""

import pathlib
import shutil
import subprocess
import uuid

import pytest

SCHEMA = pathlib.Path(__file__).parent.parent / "schema.sql"


def psql(db: str, sql: str) -> subprocess.CompletedProcess:
    return subprocess.run(["psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-d", db, "-c", sql], capture_output=True, text=True)


def _server_up() -> bool:
    return shutil.which("psql") is not None and psql("postgres", "select 1").returncode == 0


pytestmark = pytest.mark.skipif(not _server_up(), reason="no local PostgreSQL")

SEED = """
INSERT INTO ai_system VALUES ('acme', 'sys-1', 'CV screener', 'rank applicants'), ('globex', 'sys-2', 'Credit model', 'score loans');
INSERT INTO cycle (tenant_id, id, system_id, trigger, catalog_version, intended_purpose, system_version, acceptable_score, review_interval_days, created_by)
  VALUES ('acme', 'cyc-1', 'sys-1', 'initial', 'v', 'rank applicants', '2.3.0', 6, 365, 'ana'),
         ('globex', 'cyc-2', 'sys-2', 'initial', 'v', 'score loans', '1.0', 6, 365, 'eve');
INSERT INTO risk (tenant_id, id, cycle_id, title, harms, context, likelihood, severity)
  VALUES ('acme', 'risk-1', 'cyc-1', 'bias', ARRAY['fundamental_rights'], 'intended_use', 4, 4);
INSERT INTO measure VALUES ('acme', 'msr-1', 'cyc-1', 'design', 'reweigh', 'git:abc');
INSERT INTO test_plan (tenant_id, id, cycle_id, measure_id, metric, metric_kind, comparator, threshold, confidence, defined_by)
  VALUES ('acme', 'tp-1', 'cyc-1', 'msr-1', 'selection_ratio', 'estimate', '>=', 0.9, 0.95, 'ana');
INSERT INTO test_result (tenant_id, id, cycle_id, plan_id, estimate, bound, sample_size, run_ref)
  VALUES ('acme', 'tr-1', 'cyc-1', 'tp-1', 0.86, 0.84, 4000, 'ci:1');
INSERT INTO audit_event VALUES ('acme', 0, now(), 'ana', 'open', 'cycle', 'cyc-1', '{}', repeat('0', 64), 'h0');
"""


@pytest.fixture
def db():
    """A fresh database per test, so each test starts from the same rows."""
    suffix = uuid.uuid4().hex[:8]
    name, role = f"art9_test_{suffix}", f"art9_app_{suffix}"
    assert psql("postgres", f"CREATE DATABASE {name}").returncode == 0
    try:
        r = subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", name, "-f", str(SCHEMA)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        grants = f"CREATE ROLE {role} NOLOGIN; GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public TO {role};"
        r = psql(name, grants + SEED)
        assert r.returncode == 0, r.stderr
        yield name, role
    finally:
        psql("postgres", f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        psql("postgres", f"DROP ROLE IF EXISTS {role}")


def app(db, sql: str, tenant: str | None = "acme") -> subprocess.CompletedProcess:
    name, role = db
    tenant_sql = f"SET app.tenant_id = '{tenant}';" if tenant else ""
    return psql(name, f"SET ROLE {role}; {tenant_sql} {sql}")


def ok(db, sql, tenant="acme"):
    r = app(db, sql, tenant)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def refused(db, sql, message, tenant="acme"):
    r = app(db, sql, tenant)
    assert r.returncode != 0 and message in r.stderr, (sql, r.stderr)


def set_state(db, *states):
    for s in states:
        ok(db, f"UPDATE cycle SET state = '{s}'" + (", approved_at = now(), review_due = now() + interval '1 year'" if s == "approved" else "") + " WHERE id = 'cyc-1'")


# tenant isolation -------------------------------------------------------------

def test_a_tenant_sees_only_its_own_rows(db):
    assert ok(db, "SELECT string_agg(id, ',') FROM cycle") == "cyc-1"


def test_no_tenant_set_means_no_rows(db):
    assert ok(db, "SELECT count(*) FROM cycle", tenant=None) == "0"


def test_a_tenant_cannot_write_into_another_tenant(db):
    refused(db, "INSERT INTO ai_system VALUES ('globex', 'sys-x', 'x', 'y')", "row-level security")


def test_a_row_cannot_reference_another_tenants_row(db):
    insert = ("INSERT INTO risk (tenant_id, id, cycle_id, title, harms, context, likelihood, severity) "
              "VALUES ('acme', '{id}', '{cycle}', 't', ARRAY['safety'], 'intended_use', 1, 1)")
    ok(db, insert.format(id="risk-own", cycle="cyc-1"))  # positive control
    refused(db, insert.format(id="risk-x", cycle="cyc-2"), "foreign key")


def test_a_measure_cannot_link_a_risk_from_another_cycle(db):
    ok(db, "INSERT INTO ai_system VALUES ('acme', 'sys-3', 'x', 'y'); "
           "INSERT INTO cycle (tenant_id, id, system_id, trigger, catalog_version, intended_purpose, system_version, acceptable_score, review_interval_days, created_by) "
           "VALUES ('acme', 'cyc-3', 'sys-3', 'initial', 'v', 'y', '1', 6, 365, 'ana'); "
           "INSERT INTO risk (tenant_id, id, cycle_id, title, harms, context, likelihood, severity) VALUES ('acme', 'risk-3', 'cyc-3', 't', ARRAY['safety'], 'intended_use', 1, 1)")
    ok(db, "INSERT INTO measure_risk VALUES ('acme', 'cyc-1', 'msr-1', 'risk-1')")  # positive control
    refused(db, "INSERT INTO measure_risk VALUES ('acme', 'cyc-1', 'msr-1', 'risk-3')", "foreign key")


# what a row may hold ------------------------------------------------------------

def test_residual_risk_cannot_exceed_inherent_risk(db):
    ok(db, "UPDATE risk SET residual_likelihood = 2, residual_severity = 3 WHERE id = 'risk-1'")  # positive control
    refused(db, "UPDATE risk SET residual_likelihood = 5, residual_severity = 5 WHERE id = 'risk-1'", "check constraint")


def test_a_real_world_test_cites_its_article_60_plan(db):
    base = ("INSERT INTO test_plan (tenant_id, id, cycle_id, measure_id, metric, metric_kind, comparator, threshold, confidence, defined_by, setting, art60_ref) "
            "VALUES ('acme', '{id}', 'cyc-1', 'msr-1', 'm', 'estimate', '>=', 1, 0.9, 'ana', 'real_world', {ref})")
    ok(db, base.format(id="tp-ok", ref="'rwt-1'"))
    refused(db, base.format(id="tp-no", ref="NULL"), "check constraint")


def test_one_open_cycle_per_system(db):
    refused(db, "INSERT INTO cycle (tenant_id, id, system_id, trigger, catalog_version, intended_purpose, system_version, acceptable_score, review_interval_days, created_by) "
                "VALUES ('acme', 'cyc-9', 'sys-1', 'periodic_review', 'v', 'rank applicants', '2.3.0', 6, 365, 'ana')", "one_open_cycle_per_system")


# nothing deleted, nothing rewritten ---------------------------------------------

def test_cycle_content_is_never_deleted(db):
    for table, key in [("risk", "risk-1"), ("measure", "msr-1"), ("test_plan", "tp-1"), ("test_result", "tr-1")]:
        refused(db, f"DELETE FROM {table} WHERE id = '{key}'", "never deleted")
    refused(db, "DELETE FROM cycle WHERE id = 'cyc-1'", "append-only")


def test_a_tested_threshold_cannot_be_lowered_only_withdrawn(db):
    refused(db, "UPDATE test_plan SET threshold = 0.8 WHERE id = 'tp-1'", "withdraw it")
    refused(db, "UPDATE test_plan SET confidence = 0.6 WHERE id = 'tp-1'", "withdraw it")
    ok(db, "UPDATE test_plan SET withdrawn_reason = 'superseded by policy' WHERE id = 'tp-1'")


def test_a_result_can_only_be_voided_once_with_a_reason(db):
    refused(db, "UPDATE test_result SET bound = 0.95 WHERE id = 'tr-1'", "void it")
    refused(db, "UPDATE test_result SET voided_reason = ' ' WHERE id = 'tr-1'", "void it")
    ok(db, "UPDATE test_result SET voided_reason = 'wrong dataset' WHERE id = 'tr-1'")
    refused(db, "UPDATE test_result SET voided_reason = 'changed my mind' WHERE id = 'tr-1'", "void it")


def test_the_audit_trail_signoffs_and_releases_cannot_be_changed(db):
    for sql in ["UPDATE audit_event SET actor = 'mallory'", "DELETE FROM audit_event", "TRUNCATE audit_event"]:
        refused(db, sql, "audit_event is append-only")
    set_state(db, "submitted")
    ok(db, "INSERT INTO signoff (tenant_id, cycle_id, decision, signed_by, rationale, reviewed_hash) VALUES ('acme', 'cyc-1', 'accept', 'ria', 'ok', 'h')")
    refused(db, "UPDATE signoff SET decision = 'reject'", "signoff is append-only")
    refused(db, "DELETE FROM signoff", "signoff is append-only")


def test_the_audit_chain_cannot_fork(db):
    refused(db, "INSERT INTO audit_event VALUES ('acme', 1, now(), 'mallory', 'x', 'cycle', 'cyc-1', '{}', repeat('0', 64), 'h1')", "duplicate key")


# the workflow, enforced by the database ----------------------------------------

def test_a_submitted_cycle_is_locked(db):
    set_state(db, "submitted")
    refused(db, "UPDATE risk SET title = 'softer' WHERE id = 'risk-1'", "content is locked")
    refused(db, "INSERT INTO measure VALUES ('acme', 'msr-2', 'cyc-1', 'mitigation', 'late', NULL)", "content is locked")
    refused(db, "UPDATE test_result SET voided_reason = 'inconvenient' WHERE id = 'tr-1'", "content is locked")
    refused(db, "UPDATE cycle SET vulnerable = '{\"affects_minors\": false}' WHERE id = 'cyc-1'", "content is locked")
    set_state(db, "draft")  # recall
    ok(db, "UPDATE risk SET title = 'fixed' WHERE id = 'risk-1'")


def test_the_cycle_moves_only_along_the_workflow(db):
    refused(db, "UPDATE cycle SET state = 'approved', approved_at = now(), review_due = now() WHERE id = 'cyc-1'", "cannot move from draft to approved")
    set_state(db, "submitted", "approved")
    refused(db, "UPDATE cycle SET state = 'draft' WHERE id = 'cyc-1'", "cannot move from approved to draft")
    set_state(db, "superseded")
    refused(db, "UPDATE cycle SET state = 'approved' WHERE id = 'cyc-1'", "cannot move from superseded to approved")


def test_a_cycle_keeps_what_it_was_opened_with(db):
    refused(db, "UPDATE cycle SET acceptable_score = 12 WHERE id = 'cyc-1'", "keeps what it was opened with")
    refused(db, "UPDATE cycle SET system_version = '9.9' WHERE id = 'cyc-1'", "keeps what it was opened with")


def test_a_release_needs_an_approved_cycle_for_that_version(db):
    insert = "INSERT INTO release (tenant_id, id, system_id, cycle_id, version, released_by) VALUES ('acme', '{id}', 'sys-1', 'cyc-1', '{v}', 'ana')"
    refused(db, insert.format(id="rel-1", v="2.3.0"), "needs an approved cycle")
    set_state(db, "submitted", "approved")
    refused(db, insert.format(id="rel-2", v="2.4.0"), "needs an approved cycle")
    ok(db, insert.format(id="rel-3", v="2.3.0"))
    refused(db, "DELETE FROM release", "release is append-only")


# added with the PostgreSQL-backed service ------------------------------------------

def test_a_signoff_lands_only_on_a_submitted_cycle(db):
    insert = "INSERT INTO signoff (tenant_id, cycle_id, decision, signed_by, rationale, reviewed_hash) VALUES ('acme', 'cyc-1', 'accept', '{who}', 'ok', 'h')"
    refused(db, insert.format(who="ria"), "not submitted")
    set_state(db, "submitted")
    ok(db, insert.format(who="ria"))  # positive control
    set_state(db, "approved")
    refused(db, insert.format(who="olu"), "not submitted")


def test_a_link_is_replaced_only_while_the_cycle_is_editable(db):
    ok(db, "INSERT INTO measure_risk VALUES ('acme', 'cyc-1', 'msr-1', 'risk-1')")
    ok(db, "DELETE FROM measure_risk WHERE measure_id = 'msr-1'")  # relinking a draft
    ok(db, "INSERT INTO measure_risk VALUES ('acme', 'cyc-1', 'msr-1', 'risk-1')")
    set_state(db, "submitted")
    refused(db, "DELETE FROM measure_risk WHERE measure_id = 'msr-1'", "content is locked")


def test_numbers_are_finite_and_proportions_lie_between_0_and_1(db):
    plan = ("INSERT INTO test_plan (tenant_id, id, cycle_id, measure_id, metric, metric_kind, comparator, threshold, confidence, defined_by) "
            "VALUES ('acme', '{id}', 'cyc-1', 'msr-1', 'm', '{kind}', '>=', {t}, 0.95, 'ana')")
    ok(db, plan.format(id="tp-ok", kind="proportion", t="0.9"))  # positive control
    refused(db, plan.format(id="tp-inf", kind="estimate", t="'-Infinity'"), "check constraint")
    refused(db, plan.format(id="tp-nan", kind="estimate", t="'NaN'"), "check constraint")
    refused(db, plan.format(id="tp-big", kind="proportion", t="1.5"), "check constraint")
    res = ("INSERT INTO test_result (tenant_id, id, cycle_id, plan_id, estimate, bound, sample_size, run_ref) "
           "VALUES ('acme', '{id}', 'cyc-1', 'tp-1', {e}, {b}, 1, 'ci')")
    ok(db, res.format(id="tr-ok", e="0.5", b="0.4"))  # positive control
    refused(db, res.format(id="tr-e", e="'Infinity'", b="0.4"), "check constraint")
    refused(db, res.format(id="tr-n", e="'NaN'", b="0.4"), "check constraint")
    refused(db, res.format(id="tr-b", e="0.5", b="'-Infinity'"), "check constraint")


def test_a_cycle_is_abandoned_only_while_editable_and_with_a_reason(db):
    refused(db, "UPDATE cycle SET state = 'abandoned' WHERE id = 'cyc-1'", "check constraint")
    set_state(db, "submitted")
    refused(db, "UPDATE cycle SET state = 'abandoned', abandoned_reason = 'x' WHERE id = 'cyc-1'", "cannot move from submitted to abandoned")
    set_state(db, "draft")
    ok(db, "UPDATE cycle SET state = 'abandoned', abandoned_reason = 'opened for the wrong system' WHERE id = 'cyc-1'")
    refused(db, "UPDATE cycle SET state = 'draft' WHERE id = 'cyc-1'", "cannot move from abandoned to draft")


def test_membership_stays_inside_its_tenant(db):
    ok(db, "INSERT INTO member VALUES ('acme', 'ana', 'Ana', 'preparer', true)")
    refused(db, "INSERT INTO member VALUES ('globex', 'mallory', 'M', 'admin', true)", "row-level security")
    refused(db, "INSERT INTO member VALUES ('acme', 'bob', 'Bob', 'superuser', true)", "check constraint")
    assert ok(db, "SELECT count(*) FROM member", tenant="globex") == "0"
