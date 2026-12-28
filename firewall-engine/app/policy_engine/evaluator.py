from dataclasses import dataclass
from typing import Any
from app.core.enums import PolicyDecisionType


def _get_field_value(ctx: dict[str, Any], field: str) -> tuple[bool, Any]:
    cur: Any = ctx
    for part in field.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def evaluate_condition_node(node: dict[str, Any], ctx: dict[str, Any]) -> bool:
    if "all" in node:
        return all(evaluate_condition_node(c, ctx) for c in node["all"])
    if "any" in node:
        return any(evaluate_condition_node(c, ctx) for c in node["any"])
    if "not" in node:
        return not evaluate_condition_node(node["not"], ctx)

    field = node["field"]
    op = node["operator"]
    expected = node.get("value")
    exists, actual = _get_field_value(ctx, field)

    if op == "exists":
        return exists
    if op == "is_not_null":
        return exists and actual is not None
    if not exists:
        return False

    if op == "equals":
        return actual == expected
    if op == "not_equals":
        return actual != expected
    if op == "in":
        return actual in expected
    if op == "not_in":
        return actual not in expected
    if op == "greater_than":
        return actual > expected
    if op == "greater_than_or_equal":
        return actual >= expected
    if op == "less_than":
        return actual < expected
    if op == "less_than_or_equal":
        return actual <= expected
    if op == "contains":
        return expected in actual
    if op == "starts_with":
        return isinstance(actual, str) and actual.startswith(str(expected))
    if op == "ends_with":
        return isinstance(actual, str) and actual.endswith(str(expected))
    raise ValueError(f"Unsupported operator: {op}")


@dataclass(frozen=True)
class MatchedPolicy:
    policy_id: str
    version: int
    effect: PolicyDecisionType
    priority: int


def resolve_policy_conflicts(matched: list[MatchedPolicy]) -> tuple[PolicyDecisionType, str]:
    """Deterministic precedence: BLOCK > REQUIRE_APPROVAL > ALLOW. Default is BLOCK."""
    if not matched:
        return PolicyDecisionType.BLOCK, "No matching authorization policy (default deny)"

    ordered = sorted(matched, key=lambda m: (-m.priority, m.policy_id))
    effects = {m.effect for m in ordered}
    if PolicyDecisionType.BLOCK in effects:
        return PolicyDecisionType.BLOCK, "Blocked by explicit BLOCK policy"
    if PolicyDecisionType.REQUIRE_APPROVAL in effects:
        return PolicyDecisionType.REQUIRE_APPROVAL, "Approval required by policy"
    return PolicyDecisionType.ALLOW, "Allowed by matching policy"
