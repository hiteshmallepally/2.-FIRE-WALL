import uuid
from typing import Any, Optional
import httpx


class FirewallClientError(Exception):
    pass


class FirewallClient:
    def __init__(self, base_url: str, api_key: str, timeout: float = 10.0) -> None:
        if not base_url or not api_key:
            raise ValueError("base_url and api_key are required")
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._timeout = timeout

    def execute_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        idempotency_key: Optional[str] = None,
    ) -> dict[str, Any]:
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "X-Correlation-ID": str(uuid.uuid4()),
        }
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        with httpx.Client(timeout=self._timeout) as client:
            resp = client.post(
                f"{self._base_url}/execute",
                json={"tool_name": tool_name, "arguments": arguments},
                headers=headers,
            )
            if resp.status_code >= 400:
                raise FirewallClientError(f"Firewall error {resp.status_code}: {resp.text}")
            return resp.json()
