from dataclasses import dataclass
from app.authorization.permissions import Role


@dataclass(frozen=True)
class TenantContext:
    organization_id: str
    principal_id: str
    principal_type: str  # "user" | "service_account" | "api_key"
    role: Role
    permissions: frozenset[str]
    request_id: str
