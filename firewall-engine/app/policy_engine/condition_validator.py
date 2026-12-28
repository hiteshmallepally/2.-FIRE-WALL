from typing import Any

ALLOWED_FIELDS = {
    "user_id",
    "principal_type",
    "organization_id",
    "account_status",
    "role",
    "permissions",
    "service_account",
    "tool_name",
    "tool_category",
    "tool_risk_level",
    "tool_enabled",
    "environment",
    "data.sensitivity",
    "arguments.operation",
    "arguments.file_path",
    "arguments.resource_type",
    "arguments.destination",
}

ALLOWED_OPERATORS = {
    "equals",
    "not_equals",
    "in",
    "not_in",
    "greater_than",
    "greater_than_or_equal",
    "less_than",
    "less_than_or_equal",
    "contains",
    "starts_with",
    "ends_with",
    "exists",
    "is_not_null",
}

MAX_DEPTH = 5
MAX_CONDITIONS = 50


def validate_conditions(node: Any, depth: int = 0, counter: list[int] | None = None) -> None:
    if counter is None:
        counter = [0]
    if depth > MAX_DEPTH:
        raise ValueError(f"Condition nesting exceeds max depth {MAX_DEPTH}")
    if not isinstance(node, dict):
        raise ValueError("Condition node must be a dict")

    if "all" in node:
        if not isinstance(node["all"], list):
            raise ValueError("'all' must be a list")
        for child in node["all"]:
            validate_conditions(child, depth + 1, counter)
        return

    if "any" in node:
        if not isinstance(node["any"], list):
            raise ValueError("'any' must be a list")
        for child in node["any"]:
            validate_conditions(child, depth + 1, counter)
        return

    if "not" in node:
        validate_conditions(node["not"], depth + 1, counter)
        return

    counter[0] += 1
    if counter[0] > MAX_CONDITIONS:
        raise ValueError(f"Condition count exceeds max {MAX_CONDITIONS}")

    field = node.get("field")
    op = node.get("operator")
    if field not in ALLOWED_FIELDS:
        raise ValueError(f"Disallowed condition field: {field}")
    if op not in ALLOWED_OPERATORS:
        raise ValueError(f"Disallowed condition operator: {op}")
