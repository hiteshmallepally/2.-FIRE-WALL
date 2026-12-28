import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class ChainedAuditEvent:
    event_id: str
    tenant_id: str
    event_type: str
    actor_id: str
    execution_id: str
    decision: str
    metadata: dict[str, Any]
    previous_hash: str
    current_hash: str
    schema_version: int = 1
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


def _canonical_event_payload(
    *,
    event_id: str,
    tenant_id: str,
    event_type: str,
    actor_id: str,
    execution_id: str,
    decision: str,
    metadata: dict[str, Any],
    previous_hash: str,
    schema_version: int,
    timestamp: str,
) -> str:
    return json.dumps(
        {
            "event_id": event_id,
            "tenant_id": tenant_id,
            "event_type": event_type,
            "actor_id": actor_id,
            "execution_id": execution_id,
            "decision": decision,
            "metadata": metadata,
            "previous_hash": previous_hash,
            "schema_version": schema_version,
            "timestamp": timestamp,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


class HashChainedAuditStore:
    def __init__(self) -> None:
        self._chains: dict[str, list[ChainedAuditEvent]] = {}

    def append(
        self,
        *,
        tenant_id: str,
        event_type: str,
        actor_id: str,
        execution_id: str,
        decision: str,
        metadata: dict[str, Any],
    ) -> ChainedAuditEvent:
        chain = self._chains.setdefault(tenant_id, [])
        prev_hash = chain[-1].current_hash if chain else "GENESIS"
        event_id = str(uuid.uuid4())
        ts = datetime.now(timezone.utc).isoformat()
        payload = _canonical_event_payload(
            event_id=event_id,
            tenant_id=tenant_id,
            event_type=event_type,
            actor_id=actor_id,
            execution_id=execution_id,
            decision=decision,
            metadata=metadata,
            previous_hash=prev_hash,
            schema_version=1,
            timestamp=ts,
        )
        cur_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        evt = ChainedAuditEvent(
            event_id=event_id,
            tenant_id=tenant_id,
            event_type=event_type,
            actor_id=actor_id,
            execution_id=execution_id,
            decision=decision,
            metadata=metadata,
            previous_hash=prev_hash,
            current_hash=cur_hash,
            timestamp=ts,
        )
        chain.append(evt)
        return evt

    def verify_chain(self, tenant_id: str) -> tuple[bool, str]:
        chain = self._chains.get(tenant_id, [])
        expected_prev = "GENESIS"
        for idx, evt in enumerate(chain):
            if evt.previous_hash != expected_prev:
                return False, f"Broken previous_hash at index {idx}"
            payload = _canonical_event_payload(
                event_id=evt.event_id,
                tenant_id=evt.tenant_id,
                event_type=evt.event_type,
                actor_id=evt.actor_id,
                execution_id=evt.execution_id,
                decision=evt.decision,
                metadata=evt.metadata,
                previous_hash=evt.previous_hash,
                schema_version=evt.schema_version,
                timestamp=evt.timestamp,
            )
            recomputed = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            if recomputed != evt.current_hash:
                return False, f"Tampered event hash at index {idx}"
            expected_prev = evt.current_hash
        return True, f"Verified {len(chain)} events"
