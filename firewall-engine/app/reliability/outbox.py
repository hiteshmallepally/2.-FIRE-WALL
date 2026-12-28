import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class OutboxEvent:
    outbox_id: str
    tenant_id: str
    event_type: str
    payload: dict[str, Any]
    published: bool = False
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class TransactionalOutbox:
    def __init__(self) -> None:
        self._events: dict[str, OutboxEvent] = {}

    def enqueue(self, tenant_id: str, event_type: str, payload: dict[str, Any]) -> OutboxEvent:
        evt = OutboxEvent(
            outbox_id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            event_type=event_type,
            payload=payload,
        )
        self._events[evt.outbox_id] = evt
        return evt

    def pending(self) -> list[OutboxEvent]:
        return [e for e in self._events.values() if not e.published]

    def mark_published(self, outbox_id: str) -> None:
        if outbox_id in self._events:
            self._events[outbox_id].published = True
