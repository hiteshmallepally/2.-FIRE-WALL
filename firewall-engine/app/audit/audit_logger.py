import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


@dataclass(frozen=True)
class AuditEvent:
    event_id: str
    request_id: str
    user_id: str
    tenant_id: str
    tool_name: str
    decision: str
    risk_score: int
    execution_status: str
    reason: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class AuditLogger:
    def __init__(self) -> None:
        self._events: list[AuditEvent] = []

    def record(
        self,
        *,
        request_id: str,
        user_id: str,
        tenant_id: str,
        tool_name: str,
        decision: str,
        risk_score: int,
        execution_status: str,
        reason: str,
    ) -> AuditEvent:
        evt = AuditEvent(
            event_id=str(uuid.uuid4()),
            request_id=request_id,
            user_id=user_id,
            tenant_id=tenant_id,
            tool_name=tool_name,
            decision=decision,
            risk_score=risk_score,
            execution_status=execution_status,
            reason=reason,
        )
        self._events.append(evt)
        return evt

    def list_for_tenant(self, tenant_id: str, limit: int = 100) -> list[AuditEvent]:
        return [e for e in self._events if e.tenant_id == tenant_id][-limit:]
