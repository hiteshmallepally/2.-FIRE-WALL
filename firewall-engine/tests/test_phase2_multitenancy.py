import pytest
from app.authorization.permissions import Role, has_permission
from app.organizations.service import OrganizationService
from app.api_keys.service import ApiKeyService
from app.service_accounts.service import ServiceAccountService


def test_rbac_and_cross_tenant_isolation() -> None:
    orgs = OrganizationService()
    org_a = orgs.create_organization("Org A", "org-a", "owner_a")
    org_b = orgs.create_organization("Org B", "org-b", "owner_b")
    orgs.add_member(org_a.id, "dev_a", Role.DEVELOPER)
    orgs.add_member(org_a.id, "viewer_a", Role.VIEWER)

    ctx_dev = orgs.resolve_tenant_context(org_a.id, "dev_a", "req-1")
    assert has_permission(ctx_dev.permissions, "executions:execute") is True
    assert has_permission(ctx_dev.permissions, "members:remove") is False

    ctx_viewer = orgs.resolve_tenant_context(org_a.id, "viewer_a", "req-2")
    assert has_permission(ctx_viewer.permissions, "executions:execute") is False

    # Cross-tenant access must fail
    with pytest.raises(PermissionError):
        orgs.resolve_tenant_context(org_b.id, "dev_a", "req-3")


def test_api_keys_and_service_accounts_isolation() -> None:
    keys = ApiKeyService()
    rec, raw = keys.create_key("org-a", "ci-runner", ["executions:execute"])
    assert keys.verify_key(raw) is not None
    with pytest.raises(PermissionError):
        keys.revoke_key("org-b", rec.id)
    keys.revoke_key("org-a", rec.id)
    assert keys.verify_key(raw) is None

    sas = ServiceAccountService()
    sa, sa_secret = sas.create("org-a", "agent-worker", ["executions:execute"])
    assert sas.authenticate(sa_secret) is not None
    with pytest.raises(PermissionError):
        sas.revoke("org-b", sa.id)
    sas.revoke("org-a", sa.id)
    assert sas.authenticate(sa_secret) is None
