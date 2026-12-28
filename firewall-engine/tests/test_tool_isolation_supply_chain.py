import pytest
from app.isolation.sandbox_runner import (
    ToolIsolationProfile,
    ToolLifecycleStatus,
    ensure_tool_executable,
    verify_artifact_digest,
)


def test_isolation_profile_defaults_and_digest_verification() -> None:
    profile = ToolIsolationProfile()
    assert profile.network_disabled is True
    assert profile.read_only_root is True
    assert profile.no_new_privileges is True
    assert "ALL" in profile.drop_capabilities

    verify_artifact_digest("sha256:abc123", "sha256:abc123")
    with pytest.raises(PermissionError):
        verify_artifact_digest("sha256:abc123", "sha256:tampered")


def test_quarantined_and_revoked_tools_blocked() -> None:
    ensure_tool_executable(ToolLifecycleStatus.ACTIVE)
    for bad in (ToolLifecycleStatus.QUARANTINED, ToolLifecycleStatus.DISABLED, ToolLifecycleStatus.REVOKED):
        with pytest.raises(PermissionError):
            ensure_tool_executable(bad)
