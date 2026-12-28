# Agent Quarantine Procedure

- Transition agent status to `suspended` / `QUARANTINED` (`PolicyDecisionPoint` blocks all new evaluations; `PolicyEnforcementPoint` revalidates live agent status at execution time).
- Invalidate pending approvals and preserve redacted audit evidence before reactivation.
