import os
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict

from app.approvals.approval_service import ApprovalService
from app.audit.audit_logger import AuditLogger
from app.auth.jwt_handler import JwtHandler
from app.enforcement.enforcement_point import PolicyEnforcementPoint, ToolExecutionRequest
from app.policy.policy_engine import IdentityContext, PolicyDecisionPoint
from app.policy.risk_engine import RiskEngine
from app.registry.tool_registry import ToolRegistry

app = FastAPI(title="AI Tool Firewall - Phase 1", version="1.0.0")

registry = ToolRegistry()
pdp = PolicyDecisionPoint()
risk_engine = RiskEngine()
approvals = ApprovalService()
audit_logger = AuditLogger()
pep = PolicyEnforcementPoint(registry, pdp, risk_engine, approvals, audit_logger)


class CalcArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    a: float
    b: float
    op: str = "add"


def safe_calculator(a: float, b: float, op: str = "add") -> float:
    if op == "add":
        return a + b
    if op == "sub":
        return a - b
    raise ValueError("Unsupported operation")


registry.register_tool(
    tool_id="tool_calc",
    name="safe_calculator",
    description="Performs basic arithmetic",
    function=safe_calculator,
    schema=CalcArgs,
    permissions=["calculator:execute"],
    risk_level="LOW",
    timeout_seconds=3.0,
)


def get_verified_identity(
    authorization: str | None = Header(default=None),
) -> IdentityContext:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Bearer token")
    secret = os.environ.get("JWT_SECRET_KEY")
    if not secret:
        raise HTTPException(status_code=500, detail="JWT_SECRET_KEY not configured")
    try:
        claims = JwtHandler(secret).verify_access_token(authorization[7:].strip())
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired token") from exc
    return IdentityContext(
        user_id=str(claims["sub"]),
        tenant_id=str(claims.get("tenant_id", "")),
        permissions=list(claims.get("permissions", [])),
        is_approver=bool(claims.get("is_approver", False)),
    )


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/tools")
def list_tools() -> list[dict]:
    return registry.list_public_tools()


@app.post("/execute")
async def execute_tool(req: ToolExecutionRequest, identity: IdentityContext = Depends(get_verified_identity)) -> dict:
    return await pep.execute(req, identity)


@app.post("/approvals/{approval_id}/approve")
def approve(approval_id: str, identity: IdentityContext = Depends(get_verified_identity)) -> dict:
    try:
        rec = approvals.approve(approval_id, identity.tenant_id, identity.user_id)
        return {"approval_id": rec.approval_id, "status": rec.status}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@app.post("/approvals/{approval_id}/reject")
def reject(approval_id: str, identity: IdentityContext = Depends(get_verified_identity)) -> dict:
    try:
        rec = approvals.reject(approval_id, identity.tenant_id, identity.user_id)
        return {"approval_id": rec.approval_id, "status": rec.status}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@app.get("/audit")
def get_audit(identity: IdentityContext = Depends(get_verified_identity)) -> list[dict]:
    return [e.__dict__ for e in audit_logger.list_for_tenant(identity.tenant_id)]
