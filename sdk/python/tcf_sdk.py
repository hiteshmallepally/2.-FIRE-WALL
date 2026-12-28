"""Tool-Call Firewall Python SDK (zero-dependency standard library client)."""

import json
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional


class ToolCallFirewallClient:
    def __init__(self, base_url: str = "http://localhost:8080", tenant_id: str = "default"):
        self.base_url = base_url.rstrip("/")
        self.tenant_id = tenant_id

    def _post(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def evaluate(
        self,
        agent_id: str,
        user_id: str,
        tool_name: str,
        arguments: Dict[str, Any],
        policy_version: int = 1,
    ) -> Dict[str, Any]:
        return self._post(
            "/v1/firewall/evaluate",
            {
                "requestId": str(uuid.uuid4()),
                "tenantId": self.tenant_id,
                "agentId": agent_id,
                "userId": user_id,
                "toolName": tool_name,
                "arguments": arguments,
                "policyVersion": policy_version,
                "correlationId": str(uuid.uuid4()),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            },
        )

    def execute(self, request_payload: Dict[str, Any], capability_token: str) -> Dict[str, Any]:
        return self._post(
            "/v1/firewall/execute",
            {"request": request_payload, "capabilityToken": capability_token},
        )

    def resolve_approval(
        self, approval_id: str, decision: str, reviewer_id: str
    ) -> Dict[str, Any]:
        return self._post(
            "/v1/approvals/resolve",
            {
                "tenantId": self.tenant_id,
                "approvalId": approval_id,
                "decision": decision,
                "reviewerId": reviewer_id,
            },
        )
