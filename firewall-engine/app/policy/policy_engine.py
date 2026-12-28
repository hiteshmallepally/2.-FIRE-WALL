from dataclasses import dataclass
from typing import Optional
from app.core.enums import PolicyDecisionType
from app.registry.tool_registry import ToolDefinition


@dataclass(frozen=True)
class IdentityContext:
    user_id: str
    tenant_id: str
    permissions: list[str]
    is_approver: bool = False


@dataclass(frozen=True)
class PolicyDecision:
    decision: PolicyDecisionType
    reason: str
    policy_id: str


class PolicyDecisionPoint:
    """Deterministic PDP. Default behavior is DENY."""

    def evaluate(
        self,
        *,
        tool: Optional[ToolDefinition],
        identity: IdentityContext,
    ) -> PolicyDecision:
        if tool is None:
            return PolicyDecision(PolicyDecisionType.BLOCK, "Unregistered tool", "policy_unregistered")

        if not tool.enabled:
            return PolicyDecision(PolicyDecisionType.BLOCK, "Tool is disabled", "policy_disabled")

        if tool.allowed_tenants is not None and identity.tenant_id not in tool.allowed_tenants:
            return PolicyDecision(PolicyDecisionType.BLOCK, "Unauthorized tenant", "policy_tenant_deny")

        missing = [p for p in tool.permissions if p not in identity.permissions]
        if missing:
            return PolicyDecision(
                PolicyDecisionType.BLOCK,
                f"Missing required permissions: {', '.join(missing)}",
                "policy_missing_permission",
            )

        if tool.risk_level.upper() == "CRITICAL":
            return PolicyDecision(
                PolicyDecisionType.REQUIRE_APPROVAL,
                "Critical-risk operation requires human approval",
                "policy_require_approval",
            )

        return PolicyDecision(PolicyDecisionType.ALLOW, "Required permission is available", "policy_allow")
