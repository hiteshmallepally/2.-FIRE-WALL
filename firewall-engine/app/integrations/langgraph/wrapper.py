from typing import Any, Callable


class LangGraphFirewallTool:
    """Routes LangGraph tool calls exclusively through the Firewall client."""

    def __init__(self, tool_name: str, execute_fn: Callable[[str, dict[str, Any]], dict[str, Any]]) -> None:
        self.tool_name = tool_name
        self._execute_fn = execute_fn

    def invoke(self, arguments: dict[str, Any]) -> dict[str, Any]:
        res = self._execute_fn(self.tool_name, arguments)
        decision = res.get("decision")
        if decision == "BLOCK":
            return {"status": "BLOCKED", "reason": res.get("reason", "Blocked by firewall")}
        if decision == "REQUIRE_APPROVAL":
            return {"status": "PENDING_APPROVAL", "approval_id": res.get("approval_id")}
        return {"status": "COMPLETED", "result": res.get("result")}
