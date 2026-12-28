# Compromised Tool Response Runbook

1. Transition tool status to `QUARANTINED` or `REVOKED` (`ensure_tool_executable()` blocks all new executions immediately).
2. Invalidate pending approvals bound to the compromised tool version.
3. Record a `SecurityIncident` (`IncidentManager`) and preserve redacted audit evidence.
4. Require explicit re-verification and a new pinned `sha256:` digest before reactivation.
