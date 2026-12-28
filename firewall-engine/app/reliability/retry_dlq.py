import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

NON_RETRYABLE_CATEGORIES = {"POLICY_BLOCK", "APPROVAL_REJECTED", "APPROVAL_EXPIRED", "VALIDATION_ERROR", "AUTH_ERROR"}


def is_retryable(error_category: str) -> bool:
    return error_category not in NON_RETRYABLE_CATEGORIES


@dataclass
class DeadLetterRecord:
    dlq_id: str
    task_id: str
    tenant_id: str
    execution_id: str
    failure_category: str
    attempts: int
    redacted_error: str
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class DeadLetterQueue:
    def __init__(self) -> None:
        self._items: dict[str, DeadLetterRecord] = {}

    def push(self, *, task_id: str, tenant_id: str, execution_id: str, failure_category: str, attempts: int, redacted_error: str) -> DeadLetterRecord:
        rec = DeadLetterRecord(
            dlq_id=str(uuid.uuid4()),
            task_id=task_id,
            tenant_id=tenant_id,
            execution_id=execution_id,
            failure_category=failure_category,
            attempts=attempts,
            redacted_error=redacted_error,
        )
        self._items[rec.dlq_id] = rec
        return rec

    def list_for_tenant(self, tenant_id: str) -> list[DeadLetterRecord]:
        return [r for r in self._items.values() if r.tenant_id == tenant_id]
