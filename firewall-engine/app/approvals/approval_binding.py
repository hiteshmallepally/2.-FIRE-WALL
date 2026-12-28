import hashlib
import json
import secrets
from dataclasses import dataclass
from typing import Any


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)


def generate_nonce() -> tuple[str, str]:
    raw = secrets.token_urlsafe(32)
    nonce_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return raw, nonce_hash


@dataclass(frozen=True)
class ApprovalBindingInput:
    organization_id: str
    requester_id: str
    agent_id: str
    session_id: str
    tool_id: str
    tool_version: str
    normalized_arguments: dict[str, Any]
    policy_version_id: str
    execution_id: str
    expires_at_iso: str
    nonce_hash: str


def compute_approval_binding(inp: ApprovalBindingInput) -> str:
    payload = {
        "domain": "TCF_PHASE4_APPROVAL_BINDING_V1",
        "organization_id": inp.organization_id,
        "requester_id": inp.requester_id,
        "agent_id": inp.agent_id,
        "session_id": inp.session_id,
        "tool_id": inp.tool_id,
        "tool_version": inp.tool_version,
        "normalized_arguments": inp.normalized_arguments,
        "policy_version_id": inp.policy_version_id,
        "execution_id": inp.execution_id,
        "expires_at": inp.expires_at_iso,
        "nonce_hash": inp.nonce_hash,
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()
