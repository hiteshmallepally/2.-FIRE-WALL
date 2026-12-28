import uuid
from dataclasses import dataclass
from app.authorization.permissions import ROLE_PERMISSIONS, Role
from app.tenancy.tenant_context import TenantContext


@dataclass
class Organization:
    id: str
    name: str
    slug: str
    status: str = "active"


@dataclass
class Membership:
    id: str
    organization_id: str
    user_id: str
    role: Role
    status: str = "active"


class OrganizationService:
    def __init__(self) -> None:
        self._orgs: dict[str, Organization] = {}
        self._memberships: dict[tuple[str, str], Membership] = {}

    def create_organization(self, name: str, slug: str, owner_user_id: str) -> Organization:
        org = Organization(id=str(uuid.uuid4()), name=name, slug=slug)
        self._orgs[org.id] = org
        self._memberships[(org.id, owner_user_id)] = Membership(
            id=str(uuid.uuid4()), organization_id=org.id, user_id=owner_user_id, role=Role.OWNER
        )
        return org

    def add_member(self, org_id: str, user_id: str, role: Role) -> Membership:
        if org_id not in self._orgs:
            raise ValueError("Organization not found")
        m = Membership(id=str(uuid.uuid4()), organization_id=org_id, user_id=user_id, role=role)
        self._memberships[(org_id, user_id)] = m
        return m

    def resolve_tenant_context(self, org_id: str, user_id: str, request_id: str) -> TenantContext:
        org = self._orgs.get(org_id)
        if not org or org.status != "active":
            raise PermissionError("Organization invalid or inactive")
        m = self._memberships.get((org_id, user_id))
        if not m or m.status != "active":
            raise PermissionError("Active organization membership required")
        return TenantContext(
            organization_id=org.id,
            principal_id=user_id,
            principal_type="user",
            role=m.role,
            permissions=frozenset(ROLE_PERMISSIONS[m.role]),
            request_id=request_id,
        )
