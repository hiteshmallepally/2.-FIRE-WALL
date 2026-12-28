# Disaster Recovery Plan

- **Authoritative Store**: PostgreSQL (production) / SQLite `tcf.db` (local dev). Redis is used only for caching/queues, never as the sole source of truth for approvals or audit logs.
- **Fail-Safe Behavior**: If DB, Secret Manager, or Sandbox is unavailable, new protected tool executions are blocked.
- **Audit Verification**: Run `HashChainedAuditStore.verify_chain()` after any restore before resuming execution.
