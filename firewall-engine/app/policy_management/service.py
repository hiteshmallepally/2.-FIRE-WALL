import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from app.core.enums import PolicyDecisionType
from app.policy_engine.condition_validator import validate_conditions
from app.policy_engine.evaluator import MatchedPolicy, evaluate_condition_node, resolve_policy_conflicts


@dataclass(frozen=True)
class PolicyVersion:
    id: str
    policy_id: str
    organization_id: str
    version_number: int
    conditions: dict[str, Any]
    effect: PolicyDecisionType
    priority: int
    created_by: str
    change_summary: str
    content_hash: str
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class PolicyRecord:
    id: str
    organization_id: str
    name: str
    status: str  # DRAFT, ACTIVE, DISABLED, ARCHIVED
    active_version_number: Optional[int] = None
    versions: dict[int, PolicyVersion] = field(default_factory=dict)


def _hash_version(conditions: dict[str, Any], effect: PolicyDecisionType, priority: int) -> str:
    payload = json.dumps({"conditions": conditions, "effect": effect.value, "priority": priority}, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class PolicyManagementService:
    def __init__(self) -> None:
        self._policies: dict[str, PolicyRecord] = {}

    def create_policy(
        self,
        *,
        organization_id: str,
        name: str,
        conditions: dict[str, Any],
        effect: PolicyDecisionType,
        priority: int,
        created_by: str,
    ) -> PolicyRecord:
        validate_conditions(conditions)
        pid = str(uuid.uuid4())
        ver = PolicyVersion(
            id=str(uuid.uuid4()),
            policy_id=pid,
            organization_id=organization_id,
            version_number=1,
            conditions=conditions,
            effect=effect,
            priority=priority,
            created_by=created_by,
            change_summary="Initial version",
            content_hash=_hash_version(conditions, effect, priority),
        )
        rec = PolicyRecord(id=pid, organization_id=organization_id, name=name, status="DRAFT", versions={1: ver})
        self._policies[pid] = rec
        return rec

    def _get_scoped(self, organization_id: str, policy_id: str) -> PolicyRecord:
        rec = self._policies.get(policy_id)
        if not rec or rec.organization_id != organization_id:
            raise PermissionError("Policy not found for organization")
        return rec

    def update_policy(
        self,
        *,
        organization_id: str,
        policy_id: str,
        conditions: dict[str, Any],
        effect: PolicyDecisionType,
        priority: int,
        updated_by: str,
        change_summary: str = "Updated policy",
    ) -> PolicyVersion:
        validate_conditions(conditions)
        rec = self._get_scoped(organization_id, policy_id)
        next_num = max(rec.versions.keys()) + 1
        ver = PolicyVersion(
            id=str(uuid.uuid4()),
            policy_id=policy_id,
            organization_id=organization_id,
            version_number=next_num,
            conditions=conditions,
            effect=effect,
            priority=priority,
            created_by=updated_by,
            change_summary=change_summary,
            content_hash=_hash_version(conditions, effect, priority),
        )
        rec.versions[next_num] = ver
        return ver

    def activate(self, organization_id: str, policy_id: str, version_number: Optional[int] = None) -> PolicyRecord:
        rec = self._get_scoped(organization_id, policy_id)
        target = version_number if version_number is not None else max(rec.versions.keys())
        if target not in rec.versions:
            raise ValueError("Target version not found")
        rec.active_version_number = target
        rec.status = "ACTIVE"
        return rec

    def disable(self, organization_id: str, policy_id: str) -> PolicyRecord:
        rec = self._get_scoped(organization_id, policy_id)
        rec.status = "DISABLED"
        return rec

    def rollback(self, organization_id: str, policy_id: str, target_version: int, actor_id: str, reason: str) -> PolicyVersion:
        rec = self._get_scoped(organization_id, policy_id)
        if target_version not in rec.versions:
            raise ValueError("Target rollback version not found")
        old = rec.versions[target_version]
        return self.update_policy(
            organization_id=organization_id,
            policy_id=policy_id,
            conditions=old.conditions,
            effect=old.effect,
            priority=old.priority,
            updated_by=actor_id,
            change_summary=f"Rollback to v{target_version}: {reason}",
        )

    def evaluate_active(self, organization_id: str, ctx: dict[str, Any]) -> tuple[PolicyDecisionType, str, list[MatchedPolicy]]:
        matched: list[MatchedPolicy] = []
        for rec in self._policies.values():
            if rec.organization_id != organization_id or rec.status != "ACTIVE" or rec.active_version_number is None:
                continue
            ver = rec.versions[rec.active_version_number]
            if evaluate_condition_node(ver.conditions, ctx):
                matched.append(MatchedPolicy(rec.id, ver.version_number, ver.effect, ver.priority))
        decision, reason = resolve_policy_conflicts(matched)
        return decision, reason, matched

    def simulate(
        self,
        organization_id: str,
        policy_id: str,
        proposed_conditions: dict[str, Any],
        proposed_effect: PolicyDecisionType,
        proposed_priority: int,
        sample_ctx: dict[str, Any],
    ) -> dict[str, Any]:
        validate_conditions(proposed_conditions)
        self._get_scoped(organization_id, policy_id)
        current_decision, _, _ = self.evaluate_active(organization_id, sample_ctx)
        proposed_matches = evaluate_condition_node(proposed_conditions, sample_ctx)
        proposed_decision = proposed_effect if proposed_matches else current_decision
        return {
            "current_decision": current_decision.value,
            "proposed_decision": proposed_decision.value,
            "decision_changed": current_decision != proposed_decision,
        }
