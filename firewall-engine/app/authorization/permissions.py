from enum import Enum


class Role(str, Enum):
    OWNER = "OWNER"
    ADMIN = "ADMIN"
    SECURITY_ANALYST = "SECURITY_ANALYST"
    DEVELOPER = "DEVELOPER"
    VIEWER = "VIEWER"


ROLE_PERMISSIONS: dict[Role, set[str]] = {
    Role.OWNER: {
        "organization:read", "organization:update", "organization:delete",
        "members:read", "members:invite", "members:update", "members:remove",
        "tools:read", "tools:register", "tools:update", "tools:disable",
        "policies:read", "policies:create", "policies:update", "policies:delete",
        "executions:read", "executions:execute",
        "approvals:read", "approvals:approve", "approvals:reject",
        "audit:read", "api_keys:create", "api_keys:revoke",
        "service_accounts:create", "service_accounts:manage",
    },
    Role.ADMIN: {
        "organization:read", "organization:update",
        "members:read", "members:invite", "members:update",
        "tools:read", "tools:register", "tools:update", "tools:disable",
        "policies:read", "policies:create", "policies:update",
        "executions:read", "executions:execute",
        "approvals:read", "approvals:approve", "approvals:reject",
        "audit:read", "api_keys:create", "api_keys:revoke",
    },
    Role.SECURITY_ANALYST: {
        "organization:read", "tools:read", "policies:read",
        "executions:read", "approvals:read", "audit:read",
    },
    Role.DEVELOPER: {
        "organization:read", "tools:read", "policies:read",
        "executions:read", "executions:execute",
    },
    Role.VIEWER: {
        "organization:read", "tools:read", "policies:read", "executions:read",
    },
}


def has_permission(permissions: set[str] | list[str], required: str) -> bool:
    return required in permissions
