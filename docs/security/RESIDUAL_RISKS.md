# Residual Risks & Architectural Invariants

## Architectural Invariants Verified
- **PEP is the only execution gateway**: No direct tool execution endpoint exists outside `PolicyEnforcementPoint`.
- **LLM never decides authorization**: PDP + RBAC + Human Approval govern all execution.
- **Fail-closed**: Unregistered tools, missing permissions, and invalid capabilities default to `BLOCK`.

## Residual Risks
1. **Novel Prompt Injection**: Rule-based detection is advisory and cannot detect all novel/encoded prompt-injection attacks; deterministic PDP/PEP and human approvals remain the primary defense.
2. **TOCTOU Window**: Between `validateExecutionPath`/`validateNetworkDestination` and OS syscall, kernel-level race conditions remain possible without OS-level sandboxing (e.g., containers/seccomp).
3. **Hash-Chain Privileged DBA**: A privileged database administrator can rewrite an entire audit chain unless checkpoints are externally anchored.
