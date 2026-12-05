"""Append-only, hash-chained audit trail, one chain per tenant.

Each event's hash covers its content and the previous event's hash, so editing or
deleting any event breaks every hash after it. In Postgres the table also refuses
UPDATE and DELETE (see schema.sql); the chain is what an auditor can check offline.
"""

import hashlib
import json
from dataclasses import asdict, dataclass

GENESIS = "0" * 64


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


@dataclass(frozen=True)
class AuditEvent:
    seq: int
    at: str
    actor: str
    action: str
    entity: str
    entity_id: str
    payload: dict
    prev_hash: str
    hash: str

    def body(self) -> dict:
        d = asdict(self)
        d.pop("hash")
        return d


def _hash(body: dict) -> str:
    return hashlib.sha256(canonical(body).encode()).hexdigest()


class AuditLog:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def append(self, *, at: str, actor: str, action: str, entity: str, entity_id: str, payload: dict) -> AuditEvent:
        body = {
            "seq": len(self.events),
            "at": at,
            "actor": actor,
            "action": action,
            "entity": entity,
            "entity_id": entity_id,
            "payload": payload,
            "prev_hash": self.events[-1].hash if self.events else GENESIS,
        }
        event = AuditEvent(**body, hash=_hash(body))
        self.events.append(event)
        return event

    def contributors(self, cycle_id: str) -> set[str]:
        """Everyone who wrote to a cycle, taken from the trail rather than from an editable field."""
        return {e.actor for e in self.events if e.payload.get("cycle_id") == cycle_id and e.action != "signoff"}


def first_broken(events: list[AuditEvent]) -> int | None:
    """Index of the first event whose hash or link does not hold, or None if the chain is intact."""
    prev = GENESIS
    for i, e in enumerate(events):
        if e.seq != i or e.prev_hash != prev or _hash(e.body()) != e.hash:
            return i
        prev = e.hash
    return None
