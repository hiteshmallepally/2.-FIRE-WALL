import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Optional


@dataclass
class ApprovalRecord:
    approval_id: str
    tenant_id: str
    user_id: str
    tool_name: str
    args_hash: str
    arguments: dict[str, Any]
    status: str  # PENDING, APPROVED, REJECTED, CONSUMED, EXPIRED
    expires_at: datetime
    approved_by: Optional[str] = None
    decided_at: Optional[datetime] = None


def hash_arguments(arguments: dict[str, Any]) -> str:
    canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ApprovalService:
    def __init__(self, ttl_seconds: int = 300) -> None:
        self._ttl_seconds = ttl_seconds
        self._records: dict[str, ApprovalRecord] = {}

    def create_pending(self, tenant_id: str, user_id: str, tool_name: str, arguments: dict[str, Any]) -> ApprovalRecord:
        rec = ApprovalRecord(
            approval_id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            user_id=user_id,
            tool_name=tool_name,
            args_hash=hash_arguments(arguments),
            arguments=arguments,
            status="PENDING",
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=self._ttl_seconds),
        )
        self._records[rec.approval_id] = rec
        return rec

    def approve(self, approval_id: str, tenant_id: str, approver_id: str) -> ApprovalRecord:
        rec = self._records.get(approval_id)
        if not rec or rec.tenant_id != tenant_id:
            raise PermissionError("Approval not found for tenant")
        if rec.expires_at < datetime.now(timezone.utc):
            rec.status = "EXPIRED"
            raise PermissionError("Approval expired")
        if rec.status != "PENDING":
            raise ValueError(f"Approval cannot be approved from state {rec.status}")
        rec.status = "APPROVED"
        rec.approved_by = approver_id
        rec.decided_at = datetime.now(timezone.utc)
        return rec

    def reject(self, approval_id: str, tenant_id: str, approver_id: str) -> ApprovalRecord:
        rec = self._records.get(approval_id)
        if not rec or rec.tenant_id != tenant_id:
            raise PermissionError("Approval not found for tenant")
        if rec.status != "PENDING":
            raise ValueError(f"Approval cannot be rejected from state {rec.status}")
        rec.status = "REJECTED"
        rec.approved_by = approver_id
        rec.decided_at = datetime.now(timezone.utc)
        return rec

    def consume_for_execution(
        self, approval_id: str, tenant_id: str, user_id: str, tool_name: str, arguments: dict[str, Any]
    ) -> ApprovalRecord:
        rec = self._records.get(approval_id)
        if not rec or rec.tenant_id != tenant_id:
            raise PermissionError("Approval not found for tenant")
        if rec.expires_at < datetime.now(timezone.utc):
            rec.status = "EXPIRED"
            raise PermissionError("Approval expired")
        if rec.status != "APPROVED":
            raise PermissionError(f"Approval not in APPROVED state (current: {rec.status})")
        if rec.user_id != user_id or rec.tool_name != tool_name or rec.args_hash != hash_arguments(arguments):
            raise PermissionError("Approval binding mismatch")
        rec.status = "CONSUMED"
        return rec
