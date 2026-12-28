import pytest
from pydantic import BaseModel, ConfigDict
from app.approvals.approval_service import ApprovalService
from app.audit.audit_logger import AuditLogger
from app.enforcement.enforcement_point import PolicyEnforcementPoint, ToolExecutionRequest
from app.policy.policy_engine import IdentityContext, PolicyDecisionPoint
from app.policy.risk_engine import RiskEngine
from app.registry.tool_registry import ToolRegistry


class EchoArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    msg: str


@pytest.mark.asyncio
async def test_allow_block_and_single_use_approval() -> None:
    calls = {"echo": 0, "danger": 0}
    reg = ToolRegistry()
    reg.register_tool(
        tool_id="1",
        name="echo",
        description="Echo",
        function=lambda msg: (calls.__setitem__("echo", calls["echo"] + 1) or msg),
        schema=EchoArgs,
        permissions=["echo:run"],
        risk_level="LOW",
    )
    reg.register_tool(
        tool_id="2",
        name="danger",
        description="Danger",
        function=lambda msg: (calls.__setitem__("danger", calls["danger"] + 1) or msg),
        schema=EchoArgs,
        permissions=["danger:run"],
        risk_level="CRITICAL",
    )

    approvals = ApprovalService()
    pep = PolicyEnforcementPoint(reg, PolicyDecisionPoint(), RiskEngine(), approvals, AuditLogger())
    auth_user = IdentityContext(user_id="u1", tenant_id="t1", permissions=["echo:run", "danger:run"])
    unauth_user = IdentityContext(user_id="u2", tenant_id="t1", permissions=[])

    # ALLOW
    res_allow = await pep.execute(ToolExecutionRequest(tool_name="echo", arguments={"msg": "hi"}), auth_user)
    assert res_allow["decision"] == "ALLOW"
    assert calls["echo"] == 1

    # BLOCK
    res_block = await pep.execute(ToolExecutionRequest(tool_name="echo", arguments={"msg": "hi"}), unauth_user)
    assert res_block["decision"] == "BLOCK"
    assert calls["echo"] == 1

    # REQUIRE_APPROVAL -> APPROVE -> EXECUTE ONCE -> REPLAY BLOCKED
    res_req = await pep.execute(ToolExecutionRequest(tool_name="danger", arguments={"msg": "x"}), auth_user)
    assert res_req["decision"] == "REQUIRE_APPROVAL"
    assert calls["danger"] == 0

    approvals.approve(res_req["approval_id"], "t1", "admin")
    res_exec = await pep.execute(
        ToolExecutionRequest(tool_name="danger", arguments={"msg": "x"}, approval_id=res_req["approval_id"]),
        auth_user,
    )
    assert res_exec["status"] == "EXECUTED"
    assert calls["danger"] == 1

    with pytest.raises(PermissionError):
        await pep.execute(
            ToolExecutionRequest(tool_name="danger", arguments={"msg": "x"}, approval_id=res_req["approval_id"]),
            auth_user,
        )
    assert calls["danger"] == 1
