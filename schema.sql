-- PostgreSQL schema for the Article 9 workflow: the same model as art9/model.py.
--
-- The database enforces what must hold whoever connects, not only through the API:
-- * FORCED row-level security on app.tenant_id, set per transaction from the verified
--   token. Without it set, every query returns nothing (fail closed).
-- * Foreign keys include tenant_id, so no row can point at another tenant's row.
-- * Nothing is deleted. Risks are retired, plans withdrawn, results voided.
-- * Once a cycle is submitted its content is locked; state moves only along the workflow.
-- * Results, sign-offs, releases and the audit trail are append-only.

CREATE TABLE risk_policy (
  tenant_id            text PRIMARY KEY,
  acceptable_score     smallint NOT NULL CHECK (acceptable_score BETWEEN 1 AND 25),
  review_interval_days integer NOT NULL CHECK (review_interval_days BETWEEN 1 AND 3650),
  min_confidence       double precision NOT NULL CHECK (min_confidence > 0.5 AND min_confidence < 1)
);

-- Who belongs to the organisation, in which role. user_id is the identity provider's stable subject.
-- Changes are not deleted rows but updates, each one in the audit trail.
CREATE TABLE member (
  tenant_id text NOT NULL,
  user_id   text NOT NULL,
  name      text NOT NULL,
  role      text NOT NULL CHECK (role IN ('admin', 'preparer', 'risk_owner', 'auditor')),
  active    boolean NOT NULL DEFAULT true,
  PRIMARY KEY (tenant_id, user_id)
);

CREATE TABLE ai_system (
  tenant_id        text NOT NULL,
  id               text NOT NULL,
  name             text NOT NULL,
  intended_purpose text NOT NULL,
  PRIMARY KEY (tenant_id, id)
);

CREATE TABLE cycle (
  tenant_id            text NOT NULL,
  id                   text NOT NULL,
  system_id            text NOT NULL,
  trigger              text NOT NULL CHECK (trigger IN ('initial', 'substantial_modification', 'post_market_signal', 'periodic_review')),
  trigger_ref          text,
  catalog_version      text NOT NULL,                  -- which wording of Article 9 it is checked against
  intended_purpose     text NOT NULL,                  -- the purpose its risks were identified against
  system_version       text NOT NULL,                  -- the version assessed; releases must match it
  acceptable_score     smallint NOT NULL,              -- acceptance criteria fixed when the cycle opened
  review_interval_days integer NOT NULL,
  min_confidence       double precision NOT NULL DEFAULT 0.9,
  created_by           text NOT NULL,
  state                text NOT NULL DEFAULT 'draft'
                       CHECK (state IN ('draft', 'submitted', 'changes_requested', 'approved', 'superseded', 'abandoned')),
  submitted_by         text,
  approved_at          timestamptz,
  review_due           timestamptz,
  abandoned_reason     text,
  vulnerable           jsonb,                          -- the 9(9) assessment
  ord                  bigint GENERATED ALWAYS AS IDENTITY,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, system_id) REFERENCES ai_system (tenant_id, id),
  CHECK (trigger <> 'post_market_signal' OR trigger_ref IS NOT NULL),
  CHECK (state <> 'approved' OR (approved_at IS NOT NULL AND review_due IS NOT NULL)),
  CHECK (state <> 'abandoned' OR coalesce(length(trim(abandoned_reason)), 0) > 0)  -- NULL must not pass
);
CREATE UNIQUE INDEX one_open_cycle_per_system ON cycle (tenant_id, system_id) WHERE state IN ('draft', 'submitted', 'changes_requested');
CREATE UNIQUE INDEX one_approved_cycle_per_system ON cycle (tenant_id, system_id) WHERE state = 'approved';

CREATE TABLE risk (
  tenant_id                text NOT NULL,
  id                       text NOT NULL,
  cycle_id                 text NOT NULL,
  title                    text NOT NULL CHECK (length(trim(title)) > 0),
  harms                    text[] NOT NULL CHECK (cardinality(harms) > 0 AND harms <@ ARRAY['health', 'safety', 'fundamental_rights']),
  context                  text NOT NULL CHECK (context IN ('intended_use', 'foreseeable_misuse', 'post_market')),
  likelihood               smallint NOT NULL CHECK (likelihood BETWEEN 1 AND 5),
  severity                 smallint NOT NULL CHECK (severity BETWEEN 1 AND 5),
  affects_vulnerable       boolean NOT NULL DEFAULT false,
  source_ref               text,
  design_infeasible_reason text,
  residual_likelihood      smallint CHECK (residual_likelihood BETWEEN 1 AND 5),
  residual_severity        smallint CHECK (residual_severity BETWEEN 1 AND 5),
  residual_justification   text,
  retired_reason           text,
  retired_basis            text CHECK (retired_basis IN ('entered_in_error', 'duplicate', 'outside_9_3')),
  ord                      bigint GENERATED ALWAYS AS IDENTITY,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, cycle_id) REFERENCES cycle (tenant_id, id),
  CHECK (context <> 'post_market' OR source_ref IS NOT NULL),
  CHECK ((residual_likelihood IS NULL) = (residual_severity IS NULL)),
  CHECK (residual_likelihood IS NULL OR residual_likelihood * residual_severity <= likelihood * severity),
  CHECK ((retired_reason IS NULL) = (retired_basis IS NULL))
);

CREATE TABLE measure (
  tenant_id    text NOT NULL,
  id           text NOT NULL,
  cycle_id     text NOT NULL,
  kind         text NOT NULL CHECK (kind IN ('design', 'mitigation', 'deployer_information')),  -- 9(5)(a), (b), (c)
  description  text NOT NULL,
  evidence_uri text,
  withdrawn_reason text CHECK (length(trim(withdrawn_reason)) > 0),
  ord          bigint GENERATED ALWAYS AS IDENTITY,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, cycle_id, id),
  FOREIGN KEY (tenant_id, cycle_id) REFERENCES cycle (tenant_id, id)
);
ALTER TABLE risk ADD UNIQUE (tenant_id, cycle_id, id);

CREATE TABLE measure_risk (
  tenant_id  text NOT NULL,
  cycle_id   text NOT NULL,
  measure_id text NOT NULL,
  risk_id    text NOT NULL,
  PRIMARY KEY (tenant_id, measure_id, risk_id),
  -- both ends in the same cycle, not just the same tenant
  FOREIGN KEY (tenant_id, cycle_id, measure_id) REFERENCES measure (tenant_id, cycle_id, id),
  FOREIGN KEY (tenant_id, cycle_id, risk_id) REFERENCES risk (tenant_id, cycle_id, id)
);

CREATE TABLE test_plan (
  tenant_id        text NOT NULL,
  id               text NOT NULL,
  cycle_id         text NOT NULL,
  measure_id       text NOT NULL,
  metric           text NOT NULL,
  metric_kind      text NOT NULL CHECK (metric_kind IN ('proportion', 'estimate')),
  comparator       text NOT NULL CHECK (comparator IN ('>=', '<=')),
  threshold        double precision NOT NULL CHECK (threshold NOT IN ('Infinity', '-Infinity', 'NaN')),
  confidence       double precision NOT NULL CHECK (confidence > 0.5 AND confidence < 1),
  setting          text NOT NULL DEFAULT 'lab' CHECK (setting IN ('lab', 'real_world')),
  art60_ref        text,
  defined_by       text NOT NULL,
  defined_at       timestamptz NOT NULL DEFAULT now(),
  withdrawn_reason text,
  ord              bigint GENERATED ALWAYS AS IDENTITY,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, cycle_id, id),
  FOREIGN KEY (tenant_id, cycle_id, measure_id) REFERENCES measure (tenant_id, cycle_id, id),
  CHECK (metric_kind <> 'proportion' OR threshold BETWEEN 0 AND 1),
  CHECK (setting <> 'real_world' OR art60_ref IS NOT NULL)  -- 9(7)
);

CREATE TABLE test_result (
  tenant_id     text NOT NULL,
  id            text NOT NULL,
  cycle_id      text NOT NULL,
  plan_id       text NOT NULL,
  estimate      double precision NOT NULL CHECK (estimate NOT IN ('Infinity', '-Infinity', 'NaN')),
  bound         double precision NOT NULL CHECK (bound NOT IN ('Infinity', '-Infinity', 'NaN')),  -- one-sided, at the plan's confidence
  sample_size   integer NOT NULL CHECK (sample_size > 0),
  run_ref       text NOT NULL,                         -- the CI run or notebook commit that produced it
  recorded_at   timestamptz NOT NULL DEFAULT now(),
  voided_reason text,
  ord           bigint GENERATED ALWAYS AS IDENTITY,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, cycle_id, plan_id) REFERENCES test_plan (tenant_id, cycle_id, id)
);

CREATE TABLE signoff (
  tenant_id     text NOT NULL,
  id            bigint GENERATED ALWAYS AS IDENTITY,
  cycle_id      text NOT NULL,
  decision      text NOT NULL CHECK (decision IN ('accept', 'reject')),
  signed_by     text NOT NULL,
  rationale     text NOT NULL CHECK (length(trim(rationale)) > 0),
  reviewed_hash text NOT NULL,                          -- content hash of exactly what the signer read
  acknowledged  text[] NOT NULL DEFAULT '{}',
  attestations  text[] NOT NULL DEFAULT '{}',
  conditions    text,
  signed_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, cycle_id) REFERENCES cycle (tenant_id, id)
);

CREATE TABLE release (
  tenant_id   text NOT NULL,
  id          text NOT NULL,
  system_id   text NOT NULL,
  cycle_id    text NOT NULL,
  version     text NOT NULL,
  released_by text NOT NULL,
  released_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, system_id) REFERENCES ai_system (tenant_id, id),
  FOREIGN KEY (tenant_id, cycle_id) REFERENCES cycle (tenant_id, id)
);

CREATE TABLE audit_event (
  tenant_id text NOT NULL,
  seq       bigint NOT NULL,
  at        timestamptz NOT NULL,
  actor     text NOT NULL,
  action    text NOT NULL,
  entity    text NOT NULL,
  entity_id text NOT NULL,
  payload   jsonb NOT NULL,
  prev_hash text NOT NULL,
  hash      text NOT NULL,
  PRIMARY KEY (tenant_id, seq),
  UNIQUE (tenant_id, prev_hash)                         -- no forks in the chain
);

-- Append-only tables, whoever connects. Kept at least 10 years (Art. 18).
CREATE FUNCTION append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END $$;

-- Content of a cycle: never deleted, and frozen once the cycle leaves draft or changes_requested.
-- The one exception is a link between a measure and a risk, which relinking replaces; the trail keeps both.
CREATE FUNCTION cycle_content_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  row_ record;
  st text;
BEGIN
  IF TG_OP = 'DELETE' AND TG_TABLE_NAME <> 'measure_risk' THEN
    RAISE EXCEPTION '% rows are never deleted: retire, withdraw or void instead', TG_TABLE_NAME;
  END IF;
  IF TG_OP = 'DELETE' THEN
    row_ := OLD;
  ELSE
    row_ := NEW;
  END IF;
  SELECT state INTO st FROM cycle WHERE tenant_id = row_.tenant_id AND id = row_.cycle_id;
  IF st NOT IN ('draft', 'changes_requested') THEN
    RAISE EXCEPTION 'cycle % is %: its content is locked', row_.cycle_id, st;
  END IF;
  RETURN row_;
END $$;

-- A sign-off lands on a submitted cycle only, so two signers acting at once cannot both sign.
CREATE FUNCTION signoff_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM cycle c WHERE c.tenant_id = NEW.tenant_id AND c.id = NEW.cycle_id AND c.state = 'submitted') THEN
    RAISE EXCEPTION 'cycle % is not submitted: it cannot be signed', NEW.cycle_id;
  END IF;
  RETURN NEW;
END $$;

-- 9(8): a plan with results keeps its metric, threshold and confidence; only a withdrawal can be added.
CREATE FUNCTION freeze_tested_plan() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM test_result r WHERE r.tenant_id = OLD.tenant_id AND r.plan_id = OLD.id)
     AND (to_jsonb(NEW) - 'withdrawn_reason') IS DISTINCT FROM (to_jsonb(OLD) - 'withdrawn_reason') THEN
    RAISE EXCEPTION 'test plan % has results; withdraw it and define a new one', OLD.id;
  END IF;
  RETURN NEW;
END $$;

-- A result is never changed: the only update allowed is voiding it, once, with a reason.
CREATE FUNCTION void_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.voided_reason IS NOT NULL OR NEW.voided_reason IS NULL OR length(trim(NEW.voided_reason)) = 0
     OR (to_jsonb(NEW) - 'voided_reason') IS DISTINCT FROM (to_jsonb(OLD) - 'voided_reason') THEN
    RAISE EXCEPTION 'test result % cannot be changed; void it with a reason', OLD.id;
  END IF;
  RETURN NEW;
END $$;

-- The cycle moves only along the workflow, and what it was opened with never changes.
CREATE FUNCTION cycle_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.system_id, NEW.trigger, NEW.trigger_ref, NEW.catalog_version, NEW.intended_purpose, NEW.system_version,
      NEW.acceptable_score, NEW.review_interval_days, NEW.min_confidence, NEW.created_by)
     IS DISTINCT FROM
     (OLD.system_id, OLD.trigger, OLD.trigger_ref, OLD.catalog_version, OLD.intended_purpose, OLD.system_version,
      OLD.acceptable_score, OLD.review_interval_days, OLD.min_confidence, OLD.created_by) THEN
    RAISE EXCEPTION 'cycle % keeps what it was opened with', OLD.id;
  END IF;
  IF NEW.state IS DISTINCT FROM OLD.state AND (OLD.state, NEW.state) NOT IN (
       ('draft', 'submitted'), ('changes_requested', 'submitted'), ('submitted', 'draft'),
       ('submitted', 'approved'), ('submitted', 'changes_requested'), ('approved', 'superseded'),
       ('draft', 'abandoned'), ('changes_requested', 'abandoned')) THEN
    RAISE EXCEPTION 'cycle % cannot move from % to %', OLD.id, OLD.state, NEW.state;
  END IF;
  IF OLD.state NOT IN ('draft', 'changes_requested') AND NEW.vulnerable IS DISTINCT FROM OLD.vulnerable THEN
    RAISE EXCEPTION 'cycle % is %: its content is locked', OLD.id, OLD.state;
  END IF;
  RETURN NEW;
END $$;

-- A release needs the system's approved cycle, for the version that cycle assessed (9(8)).
CREATE FUNCTION release_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM cycle c WHERE c.tenant_id = NEW.tenant_id AND c.id = NEW.cycle_id
                 AND c.system_id = NEW.system_id AND c.state = 'approved' AND c.system_version = NEW.version) THEN
    RAISE EXCEPTION 'release % of % needs an approved cycle for that version', NEW.version, NEW.system_id;
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON audit_event FOR EACH ROW EXECUTE FUNCTION append_only();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_event FOR EACH STATEMENT EXECUTE FUNCTION append_only();
CREATE TRIGGER signoff_append_only BEFORE UPDATE OR DELETE ON signoff FOR EACH ROW EXECUTE FUNCTION append_only();
CREATE TRIGGER signoff_on_submitted BEFORE INSERT ON signoff FOR EACH ROW EXECUTE FUNCTION signoff_guard();
CREATE TRIGGER release_append_only BEFORE UPDATE OR DELETE ON release FOR EACH ROW EXECUTE FUNCTION append_only();
CREATE TRIGGER release_needs_approval BEFORE INSERT ON release FOR EACH ROW EXECUTE FUNCTION release_guard();
CREATE TRIGGER cycle_moves BEFORE UPDATE ON cycle FOR EACH ROW EXECUTE FUNCTION cycle_transition();
CREATE TRIGGER cycle_no_delete BEFORE DELETE ON cycle FOR EACH ROW EXECUTE FUNCTION append_only();
CREATE TRIGGER test_plan_frozen BEFORE UPDATE ON test_plan FOR EACH ROW EXECUTE FUNCTION freeze_tested_plan();
CREATE TRIGGER test_result_void_only BEFORE UPDATE ON test_result FOR EACH ROW EXECUTE FUNCTION void_only();

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['risk', 'measure', 'measure_risk', 'test_plan', 'test_result'] LOOP
    EXECUTE format('CREATE TRIGGER %I BEFORE INSERT OR UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION cycle_content_guard()',
                   t || '_cycle_content', t);
  END LOOP;
  FOREACH t IN ARRAY ARRAY['risk_policy', 'member', 'ai_system', 'cycle', 'risk', 'measure', 'measure_risk', 'test_plan',
                           'test_result', 'signoff', 'release', 'audit_event'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON %I
                       USING (tenant_id = current_setting('app.tenant_id', true))
                       WITH CHECK (tenant_id = current_setting('app.tenant_id', true))$p$, t);
  END LOOP;
END $$;
