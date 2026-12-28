import hashlib
import secrets
import uuid
from dataclasses import dataclass
from typing import Optional


@dataclass
class ServiceAccount:
    id: str
    organization_id: str
    name: str
    permissions: list[str]
    credential_hash: str
    revoked: bool = False


class ServiceAccountService:
    def __init__(self) -> None:
        self._accounts: dict[str, ServiceAccount] = {}

    def create(self, organization_id: str, name: str, permissions: list[str]) -> tuple[ServiceAccount, str]:
        raw_cred = f"sa_{secrets.token_urlsafe(32)}"
        sa = ServiceAccount(
            id=str(uuid.uuid4()),
            organization_id=organization_id,
            name=name,
            permissions=permissions,
            credential_hash=hashlib.sha256(raw_cred.encode("utf-8")).hexdigest(),
        )
        self._accounts[sa.id] = sa
        return sa, raw_cred

    def authenticate(self, raw_cred: str) -> Optional[ServiceAccount]:
        h = hashlib.sha256(raw_cred.encode("utf-8")).hexdigest()
        for sa in self._accounts.values():
            if sa.credential_hash == h and not sa.revoked:
                return sa
        return None

    def revoke(self, organization_id: str, account_id: str) -> None:
        sa = self._accounts.get(account_id)
        if not sa or sa.organization_id != organization_id:
            raise PermissionError("Service account not found for organization")
        sa.revoked = True
