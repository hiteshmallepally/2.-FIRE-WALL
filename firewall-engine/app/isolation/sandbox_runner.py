from dataclasses import dataclass
from enum import Enum


class ToolLifecycleStatus(str, Enum):
    REGISTERED = "REGISTERED"
    PENDING_VERIFICATION = "PENDING_VERIFICATION"
    VERIFIED = "VERIFIED"
    ACTIVE = "ACTIVE"
    QUARANTINED = "QUARANTINED"
    DISABLED = "DISABLED"
    REVOKED = "REVOKED"
    UNAVAILABLE = "UNAVAILABLE"


@dataclass(frozen=True)
class ToolIsolationProfile:
    cpu_quota: float = 0.5
    memory_limit_mb: int = 256
    pids_limit: int = 32
    timeout_seconds: float = 5.0
    read_only_root: bool = True
    network_disabled: bool = True
    drop_capabilities: tuple[str, ...] = ("ALL",)
    no_new_privileges: bool = True


def verify_artifact_digest(expected_digest: str, actual_digest: str) -> None:
    if not expected_digest.startswith("sha256:") or expected_digest != actual_digest:
        raise PermissionError("Tool artifact digest mismatch or unpinned digest")


def ensure_tool_executable(status: ToolLifecycleStatus) -> None:
    if status not in {ToolLifecycleStatus.ACTIVE, ToolLifecycleStatus.VERIFIED}:
        raise PermissionError(f"Tool execution blocked: lifecycle status is {status.value}")


def require_isolated_runtime(runtime_available: bool) -> None:
    """Fail-closed: never fall back to in-process execution for untrusted tools."""
    if not runtime_available:
        raise RuntimeError("Isolated sandbox runtime unavailable; untrusted tool execution is disabled")
