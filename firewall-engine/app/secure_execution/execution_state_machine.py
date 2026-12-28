from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum


class ExecutionState(str, Enum):
    REQUESTED = "REQUESTED"
    EVALUATED = "EVALUATED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    CANCELLED = "CANCELLED"
    INVALIDATED = "INVALIDATED"
    EXECUTING = "EXECUTING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


ALLOWED_TRANSITIONS: dict[ExecutionState, set[ExecutionState]] = {
    ExecutionState.REQUESTED: {ExecutionState.EVALUATED, ExecutionState.CANCELLED},
    ExecutionState.EVALUATED: {ExecutionState.PENDING_APPROVAL, ExecutionState.EXECUTING, ExecutionState.REJECTED},
    ExecutionState.PENDING_APPROVAL: {
        ExecutionState.APPROVED,
        ExecutionState.REJECTED,
        ExecutionState.EXPIRED,
        ExecutionState.CANCELLED,
    },
    ExecutionState.APPROVED: {ExecutionState.EXECUTING, ExecutionState.INVALIDATED, ExecutionState.EXPIRED},
    ExecutionState.EXECUTING: {ExecutionState.COMPLETED, ExecutionState.FAILED},
    ExecutionState.REJECTED: set(),
    ExecutionState.EXPIRED: set(),
    ExecutionState.CANCELLED: set(),
    ExecutionState.INVALIDATED: set(),
    ExecutionState.COMPLETED: set(),
    ExecutionState.FAILED: set(),
}


@dataclass
class ExecutionStateMachine:
    execution_id: str
    state: ExecutionState = ExecutionState.REQUESTED
    history: list[dict[str, str]] = field(default_factory=list)

    def transition(self, target: ExecutionState, actor_id: str, reason: str) -> ExecutionState:
        if target not in ALLOWED_TRANSITIONS[self.state]:
            raise ValueError(f"Invalid transition: {self.state.value} -> {target.value}")
        self.history.append({
            "from": self.state.value,
            "to": target.value,
            "actor_id": actor_id,
            "reason": reason,
            "at": datetime.now(timezone.utc).isoformat(),
        })
        self.state = target
        return self.state
