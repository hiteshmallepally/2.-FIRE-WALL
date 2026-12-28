from pathlib import Path
import pytest

from app.approvals.approval_binding import ApprovalBindingInput, compute_approval_binding, generate_nonce
from app.secure_execution.execution_state_machine import ExecutionState, ExecutionStateMachine
from app.secure_execution.idempotency_service import IdempotencyService
from app.tool_adapters.filesystem_adapter import resolve_sandbox_path


def test_cryptographic_approval_binding_detects_tampering() -> None:
    _, nonce_hash = generate_nonce()
    base = ApprovalBindingInput(
        organization_id="org-1",
        requester_id="user-1",
        agent_id="agent-1",
        session_id="sess-1",
        tool_id="sandbox_delete",
        tool_version="1.0.0",
        normalized_arguments={"target": "a.txt"},
        policy_version_id="pol-v1",
        execution_id="exec-1",
        expires_at_iso="2030-01-01T00:00:00Z",
        nonce_hash=nonce_hash,
    )
    h1 = compute_approval_binding(base)
    tampered_args = ApprovalBindingInput(**{**base.__dict__, "normalized_arguments": {"target": "b.txt"}})
    tampered_policy = ApprovalBindingInput(**{**base.__dict__, "policy_version_id": "pol-v2"})
    assert compute_approval_binding(tampered_args) != h1
    assert compute_approval_binding(tampered_policy) != h1


def test_execution_state_machine_and_idempotency() -> None:
    sm = ExecutionStateMachine("exec-1")
    sm.transition(ExecutionState.EVALUATED, "pdp", "Evaluated")
    sm.transition(ExecutionState.PENDING_APPROVAL, "pdp", "Needs approval")
    sm.transition(ExecutionState.APPROVED, "admin-1", "Approved")
    sm.transition(ExecutionState.EXECUTING, "pep", "Running")
    sm.transition(ExecutionState.COMPLETED, "pep", "Done")
    with pytest.raises(ValueError):
        sm.transition(ExecutionState.EXECUTING, "pep", "Replay")

    idem = IdempotencyService()
    assert idem.check_or_register(
        organization_id="org-1", principal_id="u1", operation="exec", key="k1", payload={"a": 1}, result={"ok": True}
    ) is None
    hit = idem.check_or_register(
        organization_id="org-1", principal_id="u1", operation="exec", key="k1", payload={"a": 1}
    )
    assert hit is not None and hit.result == {"ok": True}
    with pytest.raises(ValueError):
        idem.check_or_register(
            organization_id="org-1", principal_id="u1", operation="exec", key="k1", payload={"a": 2}
        )


def test_sandbox_path_traversal_blocked(tmp_path: Path) -> None:
    with pytest.raises(PermissionError):
        resolve_sandbox_path("../../etc/passwd", tmp_path)
