"""Two people acting at the same moment.

Each race holds the first person's request just after its check and before its write,
lets the second person act, then lets the first finish. Without one transaction per
request and serialized writes, the second slips in between check and write. Runs on the
memory store and on PostgreSQL (with real concurrent transactions).
"""

import threading
import time

from conftest import ANA, complete_cycle, new_system, submit

from art9 import audit as audit_mod
from art9 import service as service_mod
from art9 import store as store_mod
from art9 import workflow as workflow_mod
from art9.model import Cycle, State
from art9.service import Ctx
from art9.workflow import WorkflowError

ANA_C, BEN_C = Ctx("acme", "ana", "preparer"), Ctx("acme", "ben", "preparer")
RIA_C, OLU_C = Ctx("acme", "ria", "risk_owner"), Ctx("acme", "olu", "risk_owner")


def attempt(fn):
    try:
        fn()
        return "ok"
    except WorkflowError as e:
        return "refused" if e.status == 409 else f"{type(e).__name__} {e.status}"
    except Exception as e:  # anything else is a bug, reported as such
        return f"crash {type(e).__name__}: {e}"


def race(monkeypatch, targets, first, second, pause=0.4):
    """Pause `first` once, right after it calls any of `targets` (owner, name), and run `second` meanwhile."""
    reached = threading.Event()
    holder: dict = {}
    for owner, name in targets:
        original = getattr(owner, name)

        def hooked(*a, _original=original, **k):
            out = _original(*a, **k)
            if threading.current_thread() is holder.get("t") and not reached.is_set():
                reached.set()
                time.sleep(pause)
            return out

        monkeypatch.setattr(owner, name, hooked)
    out: dict = {}
    t1 = threading.Thread(target=lambda: out.__setitem__("first", attempt(first)))
    holder["t"] = t1
    t1.start()
    assert reached.wait(10), "the first request never reached the point of the race"
    t2 = threading.Thread(target=lambda: out.__setitem__("second", attempt(second)))
    t2.start()
    t1.join(30)
    t2.join(30)
    return out["first"], out["second"]


def test_two_people_opening_a_cycle_at_once_get_one(monkeypatch, svc, api):
    sid = new_system(api)
    opened = lambda who: lambda: svc.open_cycle(who, sid, "initial", None, "1.0")  # noqa: E731
    first, second = race(monkeypatch, [(service_mod, "Cycle")], opened(ANA_C), opened(BEN_C))
    assert sorted([first, second]) == ["ok", "refused"], (first, second)
    with svc.store.session("acme", write=False) as s:
        assert [c.state for c in s.cycles_of(sid)] == [State.DRAFT], "exactly one cycle"


def test_two_signers_at_once_sign_once(monkeypatch, svc, api):
    cid, _ = complete_cycle(api)
    cyc = submit(api, cid)
    ack = [i["id"] for i in cyc["attention_items"]]
    sign = lambda who, decision: lambda: svc.sign_off(  # noqa: E731
        who, cid, decision, "residual acceptable" if decision == "accept" else "not yet", cyc["content_hash"], ack, cyc["signer_attests"])
    first, second = race(monkeypatch, [(Cycle, "content_hash")], sign(RIA_C, "accept"), sign(OLU_C, "reject"))
    assert sorted([first, second]) == ["ok", "refused"], (first, second)
    done = svc.cycle(ANA_C, cid)
    assert len(done.signoffs) == 1
    assert done.state == (State.APPROVED if first == "ok" else State.CHANGES_REQUESTED)


def test_writes_at_once_keep_one_unbroken_audit_chain(monkeypatch, svc, api):
    new_system(api)
    create = lambda who, name: lambda: svc.create_system(who, name, "purpose")  # noqa: E731
    first, second = race(monkeypatch, [(audit_mod, "_hash"), (store_mod, "_hash")], create(ANA_C, "A"), create(BEN_C, "B"))
    assert (first, second) == ("ok", "ok"), "neither should fail: they do not conflict"
    events = svc.audit_events(ANA_C)
    assert [e.seq for e in events] == list(range(len(events)))
    assert svc.verify_audit(ANA_C)["intact"]


def test_an_edit_racing_a_submission_is_refused_not_slipped_in(monkeypatch, svc, api):
    cid, _ = complete_cycle(api)
    late = {"title": "Late untreated risk", "harms": ["safety"], "context": "intended_use", "likelihood": 5, "severity": 5,
            "affects_vulnerable": False, "source_ref": None, "design_infeasible_reason": None}
    first, second = race(monkeypatch, [(workflow_mod, "gaps")],
                         lambda: svc.submit(ANA_C, cid), lambda: svc.add_risk(BEN_C, cid, **late))
    assert (first, second) == ("ok", "refused"), (first, second)
    assert svc.cycle(ANA_C, cid).state == State.SUBMITTED
    assert svc.gaps(ANA_C, cid) == [], "what was submitted is what passed the gates"


def test_reading_while_others_write_never_fails(svc, api):
    cid, _ = complete_cycle(api)
    errors: list[str] = []
    stop = threading.Event()

    def write(who, n):
        for i in range(n):
            r = attempt(lambda: svc.add_risk(who, cid, title=f"{who.user} {i}", harms=["safety"], context="intended_use",
                                             likelihood=1, severity=1, affects_vulnerable=False, source_ref=None,
                                             design_infeasible_reason=None))
            if r != "ok":
                errors.append(r)

    def read():
        while not stop.is_set():
            r = attempt(lambda: (svc.cycle(ANA_C, cid).content_hash(), svc.gaps(ANA_C, cid), svc.verify_audit(ANA_C)))
            if r != "ok":
                errors.append(r)

    readers = [threading.Thread(target=read) for _ in range(4)]
    writers = [threading.Thread(target=write, args=(who, 15)) for who in (ANA_C, BEN_C, ANA_C, BEN_C)]
    for t in readers + writers:
        t.start()
    for t in writers:
        t.join(60)
    stop.set()
    for t in readers:
        t.join(60)
    assert errors == []
    assert len(svc.cycle(ANA_C, cid).risks) == 2 + 60
    assert svc.verify_audit(ANA_C)["intact"]


def test_the_api_serves_people_at_once(client):
    """The same through HTTP: several people at once, all answered, nothing lost."""
    from conftest import BEN, Api

    a, b = Api(client, ANA), Api(client, BEN)
    sid = new_system(a)
    codes: list[int] = []

    def go(who, n):
        for i in range(n):
            codes.append(who.call("POST", "/v1/systems", {"name": f"s{i}", "intended_purpose": "p"}).status_code)
            codes.append(who.call("GET", f"/v1/systems/{sid}/status").status_code)

    threads = [threading.Thread(target=go, args=(w, 10)) for w in (a, b, a, b)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert set(codes) == {200, 201} and len(codes) == 80
    assert a.get("/v1/audit/verify")["intact"]
