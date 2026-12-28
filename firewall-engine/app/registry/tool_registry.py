from dataclasses import dataclass
from typing import Any, Callable, Optional, Type
from pydantic import BaseModel


@dataclass(frozen=True)
class ToolDefinition:
    tool_id: str
    name: str
    description: str
    schema: Type[BaseModel]
    permissions: list[str]
    risk_level: str
    timeout_seconds: float
    enabled: bool = True
    allowed_tenants: Optional[list[str]] = None


class ToolRegistry:
    """Central registry. Never exposes internal callables via public API responses."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}
        self._callables: dict[str, Callable[..., Any]] = {}

    def register_tool(
        self,
        *,
        tool_id: str,
        name: str,
        description: str,
        function: Callable[..., Any],
        schema: Type[BaseModel],
        permissions: list[str],
        risk_level: str = "LOW",
        timeout_seconds: float = 5.0,
        enabled: bool = True,
        allowed_tenants: Optional[list[str]] = None,
    ) -> ToolDefinition:
        norm_name = name.strip().lower()
        if norm_name in self._tools:
            raise ValueError(f"Duplicate tool registration: {norm_name}")
        if not issubclass(schema, BaseModel):
            raise TypeError("Tool schema must be a Pydantic BaseModel")

        defn = ToolDefinition(
            tool_id=tool_id,
            name=norm_name,
            description=description,
            schema=schema,
            permissions=permissions,
            risk_level=risk_level,
            timeout_seconds=timeout_seconds,
            enabled=enabled,
            allowed_tenants=allowed_tenants,
        )
        self._tools[norm_name] = defn
        self._callables[norm_name] = function
        return defn

    def get_definition(self, name: str) -> Optional[ToolDefinition]:
        return self._tools.get(name.strip().lower())

    def list_public_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "tool_id": t.tool_id,
                "name": t.name,
                "description": t.description,
                "permissions": t.permissions,
                "risk_level": t.risk_level,
                "timeout_seconds": t.timeout_seconds,
                "enabled": t.enabled,
            }
            for t in self._tools.values()
        ]

    def _get_callable_for_pep(self, name: str) -> Callable[..., Any]:
        norm = name.strip().lower()
        if norm not in self._callables:
            raise KeyError(f"Unregistered tool: {norm}")
        return self._callables[norm]
