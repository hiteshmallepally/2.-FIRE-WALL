import hashlib
import json
from dataclasses import dataclass
from typing import Any, Optional


@dataclass(frozen=True)
class IdempotencyRecord:
    key: str
    organization_id: str
    principal_id: str
    operation: str
    fingerprint: str
    result: Any


class IdempotencyService:
    def __init__(self) -> None:
        self._records: dict[tuple[str, str, str, str], IdempotencyRecord] = {}

    @staticmethod
    def fingerprint(payload: dict[str, Any]) -> str:
        return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

    def check_or_register(
        self,
        *,
        organization_id: str,
        principal_id: str,
        operation: str,
        key: str,
        payload: dict[str, Any],
        result: Any = None,
    ) -> Optional[IdempotencyRecord]:
        fp = self.fingerprint(payload)
        lookup = (organization_id, principal_id, operation, key)
        existing = self._records.get(lookup)
        if existing is not None:
            if existing.fingerprint != fp:
                raise ValueError("Idempotency-Key reused with different request payload")
            return existing
        self._records[lookup] = IdempotencyRecord(
            key=key,
            organization_id=organization_id,
            principal_id=principal_id,
            operation=operation,
            fingerprint=fp,
            result=result,
        )
        return None
