import asyncio
import inspect
import uuid
from typing import Any, Optional
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.approvals.approval_service import ApprovalService
from app.audit.audit_logger import AuditLogger
from app.core.enums import ExecutionStatus, PolicyDecisionType
from app.policy.policy_engine import IdentityContext, PolicyDecisionPoint
from app.policy.risk_engine import RiskEngine
from app.registry.tool_registry import ToolRegistry


class ToolExecutionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    approval_id: Optional[str] = None
    context: dict[str, Any] = Field(default_factory=dict)


class PolicyEnforcementPoint:
    """Single central execution gateway. No tool may bypass this layer."""

    def __init__(
        self,
        registry: ToolRegistry,
        pdp: PolicyDecisionPoint,
        risk_engine: RiskEngine,
        approvals: ApprovalService,
        audit: AuditLogger,
    ) -> None:
        self._registry = registry
        self._pdp = pdp
        self._risk = risk_engine
        self._approvals = approvals
        self._audit = audit

    async def execute(self, request: ToolExecutionRequest, identity: IdentityContext) -> dict[str, Any]:
        request_id = str(uuid.uuid4())
        norm_tool = request.tool_name.strip().lower()
        tool_def = self._registry.get_definition(norm_tool)

        if tool_def is None:
            self._audit.record(
                request_id=request_id,
                user_id=identity.user_id,
                tenant_id=identity.tenant_id,
                tool_name=norm_tool,
                decision=PolicyDecisionType.BLOCK.value,
                risk_score=100,
                execution_status=ExecutionStatus.BLOCKED.value,
                reason="Unregistered tool",
            )
            return {"request_id": request_id, "decision": "BLOCK", "status": "BLOCKED", "reason": "Unregistered tool"}

        try:
            validated_args = tool_def.schema.model_validate(request.arguments)
        except ValidationError as exc:
            self._audit.record(
                request_id=request_id,
                user_id=identity.user_id,
                tenant_id=identity.tenant_id,
                tool_name=norm_tool,
                decision=PolicyDecisionType.BLOCK.value,
                risk_score=50,
                execution_status=ExecutionStatus.BLOCKED.value,
                reason="Argument validation failed",
            )
            return {"request_id": request_id, "decision": "BLOCK", "status": "BLOCKED", "reason": f"Invalid arguments: {exc.errors()}"}

        risk = self._risk.assess(tool_def.risk_level, norm_tool, validated_args.model_dump())
        decision = self._pdp.evaluate(tool=tool_def, identity=identity)

        if decision.decision == PolicyDecisionType.BLOCK:
            self._audit.record(
                request_id=request_id,
                user_id=identity.user_id,
                tenant_id=identity.tenant_id,
                tool_name=norm_tool,
                decision=decision.decision.value,
                risk_score=risk.risk_score,
                execution_status=ExecutionStatus.BLOCKED.value,
                reason=decision.reason,
            )
            return {"request_id": request_id, "decision": "BLOCK", "status": "BLOCKED", "reason": decision.reason, "risk_score": risk.risk_score}

        if decision.decision == PolicyDecisionType.REQUIRE_APPROVAL:
            if not request.approval_id:
                pending = self._approvals.create_pending(identity.tenant_id, identity.user_id, norm_tool, validated_args.model_dump())
                self._audit.record(
                    request_id=request_id,
                    user_id=identity.user_id,
                    tenant_id=identity.tenant_id,
                    tool_name=norm_tool,
                    decision="REQUIRE_APPROVAL",
                    risk_score=risk.risk_score,
                    execution_status=ExecutionStatus.PENDING_APPROVAL.value,
                    reason=decision.reason,
                )
                return {
                    "request_id": request_id,
                    "decision": "REQUIRE_APPROVAL",
                    "status": "PENDING_APPROVAL",
                    "approval_id": pending.approval_id,
                    "risk_score": risk.risk_score,
                }
            self._approvals.consume_for_execution(
                request.approval_id, identity.tenant_id, identity.user_id, norm_tool, validated_args.model_dump()
            )

        fn = self._registry._get_callable_for_pep(norm_tool)
        try:
            if inspect.iscoroutinefunction(fn):
                result = await asyncio.wait_for(fn(**validated_args.model_dump()), timeout=tool_def.timeout_seconds)
            else:
                result = await asyncio.wait_for(
                    asyncio.to_thread(fn, **validated_args.model_dump()),
                    timeout=tool_def.timeout_seconds,
                )
            self._audit.record(
                request_id=request_id,
                user_id=identity.user_id,
                tenant_id=identity.tenant_id,
                tool_name=norm_tool,
                decision="ALLOW",
                risk_score=risk.risk_score,
                execution_status=ExecutionStatus.EXECUTED.value,
                reason="Executed successfully",
            )
            return {"request_id": request_id, "decision": "ALLOW", "status": "EXECUTED", "result": result, "risk_score": risk.risk_score}
        except asyncio.TimeoutError:
            self._audit.record(
                request_id=request_id,
                user_id=identity.user_id,
                tenant_id=identity.tenant_id,
                tool_name=norm_tool,
                decision="ALLOW",
                risk_score=risk.risk_score,
                execution_status=ExecutionStatus.TIMED_OUT.value,
                reason="Execution timed out",
            )
            return {"request_id": request_id, "decision": "ALLOW", "status": "TIMED_OUT", "reason": "Tool execution timed out"}
        except Exception:
            self._audit.record(
                request_id=request_id,
                user_id=identity.user_id,
                tenant_id=identity.tenant_id,
                tool_name=norm_tool,
                decision="ALLOW",
                risk_score=risk.risk_score,
                execution_status=ExecutionStatus.FAILED.value,
                reason="Tool execution error",
            )
            return {"request_id": request_id, "decision": "ALLOW", "status": "FAILED", "reason": "Tool execution failed safely"}
