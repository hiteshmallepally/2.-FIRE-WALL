import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional


@dataclass
class ApiKeyRecord:
    id: str
    organization_id: str
    name: str
    key_prefix: str
    hashed_secret: str
    scopes: list[str]
    expires_at: datetime
    revoked: bool = False


class ApiKeyService:
    def __init__(self) -> None:
        self._keys: dict[str, ApiKeyRecord] = {}

    def create_key(self, organization_id: str, name: str, scopes: list[str], ttl_days: int = 90) -> tuple[ApiKeyRecord, str]:
        raw_secret = f"tcf_{secrets.token_urlsafe(32)}"
        rec = ApiKeyRecord(
            id=str(uuid.uuid4()),
            organization_id=organization_id,
            name=name,
            key_prefix=raw_secret[:10],
            hashed_secret=hashlib.sha256(raw_secret.encode("utf-8")).hexdigest(),
            scopes=scopes,
            expires_at=datetime.now(timezone.utc) + timedelta(days=ttl_days),
        )
        self._keys[rec.id] = rec
        return rec, raw_secret

    def verify_key(self, raw_secret: str) -> Optional[ApiKeyRecord]:
        h = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
        now = datetime.now(timezone.utc)
        for rec in self._keys.values():
            if rec.hashed_secret == h and not rec.revoked and rec.expires_at > now:
                return rec
        return None

    def revoke_key(self, organization_id: str, key_id: str) -> None:
        rec = self._keys.get(key_id)
        if not rec or rec.organization_id != organization_id:
            raise PermissionError("API key not found for organization")
        rec.revoked = True
