import asyncio
from pydantic import BaseModel, ConfigDict
from app.approvals.approval_service import ApprovalService
from app.audit.audit_logger import AuditLogger
from app.enforcement.enforcement_point import PolicyEnforcementPoint, ToolExecutionRequest
from app.policy.policy_engine import IdentityContext, PolicyDecisionPoint
from app.policy.risk_engine import RiskEngine
from app.registry.tool_registry import ToolRegistry


class CalcArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    a: float
    b: float


class DeleteArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: str


async def main() -> None:
    invocations = {"calc": 0, "delete": 0}
    reg = ToolRegistry()
    reg.register_tool(
        tool_id="t1",
        name="calc",
        description="Add two numbers",
        function=lambda a, b: (invocations.__setitem__("calc", invocations["calc"] + 1) or a + b),
        schema=CalcArgs,
        permissions=["calc:run"],
        risk_level="LOW",
    )
    reg.register_tool(
        tool_id="t2",
        name="sandbox_delete",
        description="Delete a sandbox file",
        function=lambda target: (invocations.__setitem__("delete", invocations["delete"] + 1) or f"deleted:{target}"),
        schema=DeleteArgs,
        permissions=["sandbox:delete"],
        risk_level="CRITICAL",
    )

    approvals = ApprovalService()
    pep = PolicyEnforcementPoint(reg, PolicyDecisionPoint(), RiskEngine(), approvals, AuditLogger())

    user = IdentityContext(user_id="u1", tenant_id="t1", permissions=["calc:run", "sandbox:delete"])
    no_perm = IdentityContext(user_id="u2", tenant_id="t1", permissions=[])

    print("1. ALLOW:", await pep.execute(ToolExecutionRequest(tool_name="calc", arguments={"a": 2, "b": 3}), user))
    print("2. BLOCK:", await pep.execute(ToolExecutionRequest(tool_name="calc", arguments={"a": 2, "b": 3}), no_perm))
    pending = await pep.execute(ToolExecutionRequest(tool_name="sandbox_delete", arguments={"target": "tmp.txt"}), user)
    print("3a. REQUIRE_APPROVAL:", pending)
    approvals.approve(pending["approval_id"], "t1", "admin_1")
    print("3b. AFTER APPROVE:", await pep.execute(ToolExecutionRequest(tool_name="sandbox_delete", arguments={"target": "tmp.txt"}, approval_id=pending["approval_id"]), user))
    print("Invocation counts:", invocations)


if __name__ == "__main__":
    asyncio.run(main())
