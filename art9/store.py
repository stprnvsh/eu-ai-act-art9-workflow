"""Where the data lives: in memory, or in PostgreSQL with schema.sql.

The unit of work is one transaction for one tenant. The service runs every request
inside one, so two people acting at the same moment cannot interleave inside a
check-then-write:

* Writes of one tenant are serialized: a lock in memory, a transaction-scoped
  advisory lock in PostgreSQL. A write sees everything committed before it.
* A failed write leaves nothing behind: memory restores its copy, PostgreSQL rolls back.
* Reads see one consistent state: the lock in memory, a REPEATABLE READ snapshot in PostgreSQL.

Both stores offer the same session interface, and the API tests run against both.
"""

import copy
import json
import queue
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterator

from .audit import GENESIS, AuditEvent, AuditLog, _hash
from .model import (
    AISystem,
    Comparator,
    Context,
    Cycle,
    Harm,
    Measure,
    MeasureKind,
    Member,
    MetricKind,
    Release,
    RetireBasis,
    Risk,
    RiskPolicy,
    Role,
    Setting,
    SignOff,
    State,
    TestPlan,
    TestResult,
    Trigger,
    VulnerableGroups,
)
from .workflow import WorkflowError


class StoreConflict(WorkflowError):
    """The database refused a write: a concurrent change, or a rule the service should have caught first."""


# --- memory ------------------------------------------------------------------

@dataclass
class TenantData:
    policy: RiskPolicy = field(default_factory=RiskPolicy)
    members: dict[str, Member] = field(default_factory=dict)
    systems: dict[str, AISystem] = field(default_factory=dict)
    cycles: dict[str, Cycle] = field(default_factory=dict)
    releases: list[Release] = field(default_factory=list)
    audit: AuditLog = field(default_factory=AuditLog)


class MemorySession:
    def __init__(self, data: TenantData):
        self.d = data
        self.audit = data.audit

    @property
    def policy(self) -> RiskPolicy:
        return self.d.policy

    @policy.setter
    def policy(self, p: RiskPolicy) -> None:
        self.d.policy = p

    def member(self, user_id: str) -> Member | None:
        return self.d.members.get(user_id)

    def members(self) -> list[Member]:
        return list(self.d.members.values())

    def put_member(self, m: Member) -> None:
        self.d.members[m.user_id] = m

    def system(self, system_id: str) -> AISystem | None:
        return self.d.systems.get(system_id)

    def add_system(self, s: AISystem) -> None:
        self.d.systems[s.id] = s

    def cycle(self, cycle_id: str) -> Cycle | None:
        return self.d.cycles.get(cycle_id)

    def cycles_of(self, system_id: str) -> list[Cycle]:
        return [c for c in self.d.cycles.values() if c.system_id == system_id]

    def add_cycle(self, c: Cycle) -> None:
        self.d.cycles[c.id] = c

    def add_release(self, r: Release) -> None:
        self.d.releases.append(r)


class MemoryStore:
    def __init__(self) -> None:
        self._data: dict[str, TenantData] = {}
        self._locks: dict[str, threading.RLock] = {}
        self._guard = threading.Lock()

    def _lock(self, tenant: str) -> threading.RLock:
        with self._guard:
            return self._locks.setdefault(tenant, threading.RLock())

    @contextmanager
    def session(self, tenant: str, write: bool) -> Iterator[MemorySession]:
        with self._lock(tenant):
            data = self._data.setdefault(tenant, TenantData())
            backup = copy.deepcopy(data) if write else None
            try:
                yield MemorySession(data)
            except BaseException:
                if write:
                    self._data[tenant] = backup
                raise


# --- PostgreSQL ----------------------------------------------------------------

def _p(v):
    """Plain values for the driver: enums as their values, lists element by element."""
    if isinstance(v, Enum):
        return v.value
    if isinstance(v, list):
        return [_p(x) for x in v]
    return v


def _json(obj):
    from psycopg.types.json import Jsonb

    return Jsonb(obj, dumps=lambda o: json.dumps(o, default=str))


RISK_COLS = ["id", "title", "harms", "context", "likelihood", "severity", "affects_vulnerable", "source_ref",
             "design_infeasible_reason", "residual_likelihood", "residual_severity", "residual_justification",
             "retired_reason", "retired_basis"]
PLAN_COLS = ["id", "measure_id", "metric", "metric_kind", "comparator", "threshold", "confidence", "setting",
             "art60_ref", "defined_by", "defined_at", "withdrawn_reason"]
RESULT_COLS = ["id", "plan_id", "estimate", "bound", "sample_size", "run_ref", "recorded_at", "voided_reason"]


class PgAudit:
    """The same interface as AuditLog, over audit_event. New events are written when the session commits."""

    def __init__(self, s: "PgSession"):
        self.s = s
        self.pending: list[AuditEvent] = []
        self._tail: tuple[int, str] | None = None

    def append(self, *, at: str, actor: str, action: str, entity: str, entity_id: str, payload: dict) -> AuditEvent:
        if self._tail is None:
            row = self.s.one("SELECT seq, hash FROM audit_event WHERE tenant_id = %s ORDER BY seq DESC LIMIT 1", (self.s.tenant,))
            self._tail = (row["seq"], row["hash"]) if row else (-1, GENESIS)
        body = {"seq": self._tail[0] + 1, "at": at, "actor": actor, "action": action, "entity": entity,
                "entity_id": entity_id, "payload": payload, "prev_hash": self._tail[1]}
        event = AuditEvent(**body, hash=_hash(body))
        self.pending.append(event)
        self._tail = (event.seq, event.hash)
        return event

    @property
    def events(self) -> list[AuditEvent]:
        rows = self.s.rows(
            "SELECT seq, at, actor, action, entity, entity_id, payload, prev_hash, hash FROM audit_event "
            "WHERE tenant_id = %s ORDER BY seq", (self.s.tenant,))
        stored = [AuditEvent(**{**r, "at": r["at"].isoformat()}) for r in rows]
        return stored + self.pending

    def contributors(self, cycle_id: str) -> set[str]:
        rows = self.s.rows(
            "SELECT DISTINCT actor FROM audit_event WHERE tenant_id = %s AND payload->>'cycle_id' = %s AND action <> 'signoff'",
            (self.s.tenant, cycle_id))
        mine = {e.actor for e in self.pending if e.payload.get("cycle_id") == cycle_id and e.action != "signoff"}
        return {r["actor"] for r in rows} | mine


class PgSession:
    def __init__(self, conn, tenant: str):
        self.conn, self.tenant = conn, tenant
        self._policy: RiskPolicy | None = None
        self._policy_dirty = False
        self._members: dict[str, Member | None] = {}
        self._dirty_members: set[str] = set()
        self._systems: dict[str, AISystem | None] = {}
        self._system_snap: dict[str, AISystem] = {}
        self._new_systems: list[AISystem] = []
        self._cycles: dict[str, Cycle | None] = {}
        self._cycle_snap: dict[str, Cycle] = {}
        self._new_cycles: list[Cycle] = []
        self._releases: list[Release] = []
        self.audit = PgAudit(self)

    # --- queries ---
    def rows(self, sql: str, params=()) -> list[dict]:
        from psycopg.rows import dict_row

        with self.conn.cursor(row_factory=dict_row) as cur:
            cur.execute(sql, [_p(x) for x in params])
            return cur.fetchall()

    def one(self, sql: str, params=()) -> dict | None:
        found = self.rows(sql, params)
        return found[0] if found else None

    def run(self, sql: str, params=()) -> int:
        with self.conn.cursor() as cur:
            cur.execute(sql, [_p(x) for x in params])
            return cur.rowcount

    # --- policy and people ---
    @property
    def policy(self) -> RiskPolicy:
        if self._policy is None:
            r = self.one("SELECT acceptable_score, review_interval_days, min_confidence FROM risk_policy WHERE tenant_id = %s", (self.tenant,))
            self._policy = RiskPolicy(**r) if r else RiskPolicy()
        return self._policy

    @policy.setter
    def policy(self, p: RiskPolicy) -> None:
        self._policy, self._policy_dirty = p, True

    def member(self, user_id: str) -> Member | None:
        if user_id not in self._members:
            r = self.one("SELECT user_id, name, role, active FROM member WHERE tenant_id = %s AND user_id = %s", (self.tenant, user_id))
            self._members[user_id] = Member(r["user_id"], r["name"], Role(r["role"]), r["active"]) if r else None
        return self._members[user_id]

    def members(self) -> list[Member]:
        for r in self.rows("SELECT user_id FROM member WHERE tenant_id = %s ORDER BY user_id", (self.tenant,)):
            self.member(r["user_id"])
        return [m for m in self._members.values() if m is not None]

    def put_member(self, m: Member) -> None:
        self._members[m.user_id] = m
        self._dirty_members.add(m.user_id)

    # --- systems and cycles ---
    def system(self, system_id: str) -> AISystem | None:
        if system_id not in self._systems:
            r = self.one("SELECT id, tenant_id, name, intended_purpose FROM ai_system WHERE tenant_id = %s AND id = %s", (self.tenant, system_id))
            self._systems[system_id] = AISystem(**r) if r else None
            if r:
                self._system_snap[system_id] = copy.deepcopy(self._systems[system_id])
        return self._systems[system_id]

    def add_system(self, s: AISystem) -> None:
        self._systems[s.id] = s
        self._new_systems.append(s)

    def cycle(self, cycle_id: str) -> Cycle | None:
        if cycle_id not in self._cycles:
            self._cycles[cycle_id] = self._load_cycle(cycle_id)
        return self._cycles[cycle_id]

    def cycles_of(self, system_id: str) -> list[Cycle]:
        ids = [r["id"] for r in self.rows("SELECT id FROM cycle WHERE tenant_id = %s AND system_id = %s ORDER BY ord", (self.tenant, system_id))]
        found = [self.cycle(i) for i in ids]
        return found + [c for c in self._new_cycles if c.system_id == system_id and c.id not in ids]

    def add_cycle(self, c: Cycle) -> None:
        self._cycles[c.id] = c
        self._new_cycles.append(c)

    def add_release(self, r: Release) -> None:
        self._releases.append(r)

    def _load_cycle(self, cycle_id: str) -> Cycle | None:
        t = self.tenant
        r = self.one(
            "SELECT id, tenant_id, system_id, trigger, trigger_ref, catalog_version, intended_purpose, system_version, "
            "acceptable_score, review_interval_days, min_confidence, created_by, state, submitted_by, approved_at, "
            "review_due, abandoned_reason, vulnerable FROM cycle WHERE tenant_id = %s AND id = %s", (t, cycle_id))
        if r is None:
            return None
        c = Cycle(
            r["id"], r["tenant_id"], r["system_id"], Trigger(r["trigger"]), r["trigger_ref"], r["catalog_version"],
            r["intended_purpose"], r["system_version"],
            RiskPolicy(r["acceptable_score"], r["review_interval_days"], r["min_confidence"]), r["created_by"],
            state=State(r["state"]), submitted_by=r["submitted_by"], approved_at=r["approved_at"],
            review_due=r["review_due"], abandoned_reason=r["abandoned_reason"],
            vulnerable=VulnerableGroups(**r["vulnerable"]) if r["vulnerable"] else None,
        )
        for x in self.rows(f"SELECT {', '.join(RISK_COLS)} FROM risk WHERE tenant_id = %s AND cycle_id = %s ORDER BY ord", (t, cycle_id)):
            x.update(harms=[Harm(h) for h in x["harms"]], context=Context(x["context"]),
                     retired_basis=RetireBasis(x["retired_basis"]) if x["retired_basis"] else None)
            c.risks[x["id"]] = Risk(**x)
        links: dict[str, list[str]] = {}
        for x in self.rows("SELECT measure_id, risk_id FROM measure_risk WHERE tenant_id = %s AND cycle_id = %s", (t, cycle_id)):
            links.setdefault(x["measure_id"], []).append(x["risk_id"])
        for x in self.rows("SELECT id, kind, description, evidence_uri, withdrawn_reason FROM measure "
                           "WHERE tenant_id = %s AND cycle_id = %s ORDER BY ord", (t, cycle_id)):
            c.measures[x["id"]] = Measure(x["id"], MeasureKind(x["kind"]), x["description"], sorted(links.get(x["id"], [])),
                                          x["evidence_uri"], x["withdrawn_reason"])
        for x in self.rows(f"SELECT {', '.join(PLAN_COLS)} FROM test_plan WHERE tenant_id = %s AND cycle_id = %s ORDER BY ord", (t, cycle_id)):
            x.update(metric_kind=MetricKind(x["metric_kind"]), comparator=Comparator(x["comparator"]), setting=Setting(x["setting"]))
            c.plans[x["id"]] = TestPlan(**x)
        for x in self.rows(f"SELECT {', '.join(RESULT_COLS)} FROM test_result WHERE tenant_id = %s AND cycle_id = %s ORDER BY ord", (t, cycle_id)):
            c.results[x["id"]] = TestResult(**x)
        for x in self.rows("SELECT decision, signed_by, rationale, reviewed_hash, acknowledged, attestations, conditions, signed_at "
                           "FROM signoff WHERE tenant_id = %s AND cycle_id = %s ORDER BY id", (t, cycle_id)):
            c.signoffs.append(SignOff(x["decision"], x["signed_by"], x["rationale"], x["reviewed_hash"], list(x["acknowledged"]),
                                      list(x["attestations"]), x["conditions"], x["signed_at"]))
        self._cycle_snap[cycle_id] = copy.deepcopy(c)
        return c

    # --- writing back what changed ---
    def flush(self) -> None:
        t = self.tenant
        if self._policy_dirty:
            p = self._policy
            self.run("INSERT INTO risk_policy VALUES (%s, %s, %s, %s) ON CONFLICT (tenant_id) DO UPDATE SET "
                     "acceptable_score = EXCLUDED.acceptable_score, review_interval_days = EXCLUDED.review_interval_days, "
                     "min_confidence = EXCLUDED.min_confidence", (t, p.acceptable_score, p.review_interval_days, p.min_confidence))
        for uid in sorted(self._dirty_members):
            m = self._members[uid]
            self.run("INSERT INTO member VALUES (%s, %s, %s, %s, %s) ON CONFLICT (tenant_id, user_id) DO UPDATE SET "
                     "name = EXCLUDED.name, role = EXCLUDED.role, active = EXCLUDED.active", (t, m.user_id, m.name, m.role, m.active))
        for s in self._new_systems:
            self.run("INSERT INTO ai_system VALUES (%s, %s, %s, %s)", (t, s.id, s.name, s.intended_purpose))
        for sid, old in self._system_snap.items():
            s = self._systems[sid]
            if s != old:
                self.run("UPDATE ai_system SET name = %s, intended_purpose = %s WHERE tenant_id = %s AND id = %s",
                         (s.name, s.intended_purpose, t, sid))
        for c in self._new_cycles:
            self.run(
                "INSERT INTO cycle (tenant_id, id, system_id, trigger, trigger_ref, catalog_version, intended_purpose, "
                "system_version, acceptable_score, review_interval_days, min_confidence, created_by, state, vulnerable) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'draft', NULL)",
                (t, c.id, c.system_id, c.trigger, c.trigger_ref, c.catalog_version, c.intended_purpose, c.system_version,
                 c.policy.acceptable_score, c.policy.review_interval_days, c.policy.min_confidence, c.created_by))
            self._cycle_snap[c.id] = Cycle(c.id, c.tenant_id, c.system_id, c.trigger, c.trigger_ref, c.catalog_version,
                                           c.intended_purpose, c.system_version, c.policy, c.created_by)
        cycles = [c for c in self._cycles.values() if c is not None]
        for c in cycles:
            self._flush_content(c)
        # a cycle being superseded leaves 'approved' before its successor enters it (one approved cycle per system)
        for c in sorted(cycles, key=lambda c: c.state != State.SUPERSEDED):
            self._flush_cycle_row(c)
        for r in self._releases:
            self.run("INSERT INTO release VALUES (%s, %s, %s, %s, %s, %s, %s)",
                     (t, r.id, r.system_id, r.cycle_id, r.version, r.released_by, r.released_at))
        for e in self.audit.pending:
            self.run("INSERT INTO audit_event VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                     (t, e.seq, e.at, e.actor, e.action, e.entity, e.entity_id, _json(e.payload), e.prev_hash, e.hash))

    def _flush_content(self, c: Cycle) -> None:
        t, old = self.tenant, self._cycle_snap[c.id]
        for rid, r in c.risks.items():
            vals = [getattr(r, k) for k in RISK_COLS]
            if rid not in old.risks:
                self.run(f"INSERT INTO risk (tenant_id, cycle_id, {', '.join(RISK_COLS)}) VALUES (%s, %s{', %s' * len(RISK_COLS)})",
                         (t, c.id, *vals))
            elif r != old.risks[rid]:
                sets = ", ".join(f"{k} = %s" for k in RISK_COLS[1:])
                self.run(f"UPDATE risk SET {sets} WHERE tenant_id = %s AND id = %s", (*vals[1:], t, rid))
        for mid, m in c.measures.items():
            before = old.measures.get(mid)
            if before is None:
                self.run("INSERT INTO measure (tenant_id, id, cycle_id, kind, description, evidence_uri, withdrawn_reason) "
                         "VALUES (%s, %s, %s, %s, %s, %s, %s)", (t, mid, c.id, m.kind, m.description, m.evidence_uri, m.withdrawn_reason))
            elif (m.description, m.evidence_uri, m.withdrawn_reason) != (before.description, before.evidence_uri, before.withdrawn_reason):
                self.run("UPDATE measure SET description = %s, evidence_uri = %s, withdrawn_reason = %s WHERE tenant_id = %s AND id = %s",
                         (m.description, m.evidence_uri, m.withdrawn_reason, t, mid))
            had = set(before.risk_ids) if before else set()
            for rid in sorted(had - set(m.risk_ids)):
                self.run("DELETE FROM measure_risk WHERE tenant_id = %s AND measure_id = %s AND risk_id = %s", (t, mid, rid))
            for rid in sorted(set(m.risk_ids) - had):
                self.run("INSERT INTO measure_risk VALUES (%s, %s, %s, %s)", (t, c.id, mid, rid))
        for pid, p in c.plans.items():
            if pid not in old.plans:
                vals = [getattr(p, k) for k in PLAN_COLS]
                self.run(f"INSERT INTO test_plan (tenant_id, cycle_id, {', '.join(PLAN_COLS)}) VALUES (%s, %s{', %s' * len(PLAN_COLS)})",
                         (t, c.id, *vals))
            elif p != old.plans[pid]:
                self.run("UPDATE test_plan SET withdrawn_reason = %s WHERE tenant_id = %s AND id = %s", (p.withdrawn_reason, t, pid))
        for tid, x in c.results.items():
            if tid not in old.results:
                vals = [getattr(x, k) for k in RESULT_COLS]
                self.run(f"INSERT INTO test_result (tenant_id, cycle_id, {', '.join(RESULT_COLS)}) VALUES (%s, %s{', %s' * len(RESULT_COLS)})",
                         (t, c.id, *vals))
            elif x != old.results[tid]:
                self.run("UPDATE test_result SET voided_reason = %s WHERE tenant_id = %s AND id = %s", (x.voided_reason, t, tid))

    def _flush_cycle_row(self, c: Cycle) -> None:
        t, old = self.tenant, self._cycle_snap[c.id]
        for s in c.signoffs[len(old.signoffs):]:
            self.run("INSERT INTO signoff (tenant_id, cycle_id, decision, signed_by, rationale, reviewed_hash, acknowledged, "
                     "attestations, conditions, signed_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                     (t, c.id, s.decision, s.by, s.rationale, s.reviewed_hash, s.acknowledged, s.attestations, s.conditions, s.at))
        now = (c.state, c.submitted_by, c.approved_at, c.review_due, c.abandoned_reason, c.vulnerable)
        then = (old.state, old.submitted_by, old.approved_at, old.review_due, old.abandoned_reason, old.vulnerable)
        if now == then:
            return
        # the per-tenant lock orders writers; the cycle_transition trigger refuses any move the workflow does not allow
        self.run(
            "UPDATE cycle SET state = %s, submitted_by = %s, approved_at = %s, review_due = %s, abandoned_reason = %s, vulnerable = %s "
            "WHERE tenant_id = %s AND id = %s",
            (c.state, c.submitted_by, c.approved_at, c.review_due, c.abandoned_reason,
             _json(c.vulnerable.__dict__) if c.vulnerable else None, t, c.id))


class PgStore:
    """PostgreSQL through psycopg. Connects as the application role, so row-level security applies."""

    def __init__(self, conninfo: str, idle: int = 8):
        self.conninfo = conninfo
        self._idle: queue.LifoQueue = queue.LifoQueue(maxsize=idle)

    def _acquire(self):
        import psycopg

        try:
            return self._idle.get_nowait()
        except queue.Empty:
            return psycopg.connect(self.conninfo, autocommit=True, options="-c TimeZone=UTC")

    def _give_back(self, conn) -> None:
        import psycopg

        if conn.closed or conn.info.transaction_status != psycopg.pq.TransactionStatus.IDLE:
            conn.close()
            return
        try:
            self._idle.put_nowait(conn)
        except queue.Full:
            conn.close()

    def close(self) -> None:
        while True:
            try:
                self._idle.get_nowait().close()
            except queue.Empty:
                return

    @contextmanager
    def session(self, tenant: str, write: bool) -> Iterator[PgSession]:
        import psycopg

        conn = self._acquire()
        try:
            with conn.transaction():
                if not write:
                    conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                conn.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
                if write:
                    conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 9))", (tenant,))
                s = PgSession(conn, tenant)
                yield s
                if write:
                    s.flush()
        except (psycopg.errors.IntegrityError, psycopg.errors.RaiseException) as e:
            raise StoreConflict(f"the database refused the change: {e.diag.message_primary}") from e
        finally:
            self._give_back(conn)
