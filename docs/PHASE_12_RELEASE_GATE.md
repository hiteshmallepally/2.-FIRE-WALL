# Phase 12 Release Gate — PostgreSQL Persistence & Auth Migration

**Status: BLOCKED (No live PostgreSQL instance on this Windows host)**

- **Schema & RLS Ready**: `migrations/001_initial_postgresql.sql` and `firewall-engine/app/database/rls.sql` define `tenants`, `users`, `sessions`, `api_keys`, `agents`, `policy_rules`, `approvals`, and `audit_logs`.
- **Local Verification (`npm test`)**: **16/16 passed** across 5 suites using `tcf.db` (SQLite WAL) + in-memory `AuthService`.
- **Blocker**: Live PostgreSQL connection-pool, restart-survival, and concurrent refresh-token rotation tests require a running PostgreSQL 16 instance.
