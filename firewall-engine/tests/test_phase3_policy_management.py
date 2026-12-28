import pytest
from app.core.enums import PolicyDecisionType
from app.policy_engine.condition_validator import validate_conditions
from app.policy_management.service import PolicyManagementService


def test_dynamic_policy_lifecycle_simulation_and_rollback() -> None:
    svc = PolicyManagementService()
    pol = svc.create_policy(
        organization_id="org-1",
        name="Block prod delete",
        conditions={"all": [{"field": "environment", "operator": "equals", "value": "production"}, {"field": "arguments.operation", "operator": "equals", "value": "delete"}]},
        effect=PolicyDecisionType.BLOCK,
        priority=100,
        created_by="owner-1",
    )
    svc.activate("org-1", pol.id, 1)

    ctx = {"environment": "production", "arguments": {"operation": "delete"}}
    dec, _, matched = svc.evaluate_active("org-1", ctx)
    assert dec == PolicyDecisionType.BLOCK
    assert len(matched) == 1

    # Simulate changing to REQUIRE_APPROVAL without mutating active state
    sim = svc.simulate("org-1", pol.id, pol.versions[1].conditions, PolicyDecisionType.REQUIRE_APPROVAL, 100, ctx)
    assert sim["current_decision"] == "BLOCK"
    assert sim["proposed_decision"] == "REQUIRE_APPROVAL"
    assert sim["decision_changed"] is True

    # Rollback to v1 creates v2
    v2 = svc.rollback("org-1", pol.id, 1, "owner-1", "Keep strict block")
    assert v2.version_number == 2
    assert len(pol.versions) == 2

    # Cross-tenant access must fail
    with pytest.raises(PermissionError):
        svc.disable("org-2", pol.id)


def test_invalid_condition_rejected() -> None:
    with pytest.raises(ValueError):
        validate_conditions({"field": "__import__('os')", "operator": "equals", "value": "x"})
