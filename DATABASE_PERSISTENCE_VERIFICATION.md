# Database Persistence Verification

## 1. Remaining In-Memory & Local State Inventory

| Module | Current Storage | Security-Critical? | Target PostgreSQL Table | Status |
|---|---|---|---|---|
| `src/auth/service.ts` (`users`, `sessions`, `accessTokens`, `apiKeys`) | In-memory `Map` | **Yes** (lost on restart) | `users`, `sessions`, `api_keys` | Schema in `migrations/001_initial_postgresql.sql`; **NOT TESTED** against live PostgreSQL |
| `src/db/database.ts` (`agents`, `policy_rules`, `audit_logs`) | SQLite (`tcf.db` WAL) | **Yes** (local dev only) | `agents`, `policy_rules`, `audit_logs` | Schema ready; **NOT TESTED** against live PostgreSQL |
| `src/governance/service.ts` (`approvals`, `monthlyUsage`) | In-memory `Map` | **Yes** (approvals) | `approvals` | Schema ready; **NOT TESTED** |
| `firewall-engine/app/approvals/approval_service.py` (`_records`) | In-memory `dict` | **Yes** | `approvals` | **NOT TESTED** |
| `src/core/capability.ts` (`consumedJtis`, `revokedJtis`) | In-memory `Set` | **Yes** (30s TTL replay) | Redis / PostgreSQL | **NOT TESTED** |

## 2. Verification Status
- **Local Node.js 24 (`npm test`)**: **16/16 passed** (using `tcf.db` SQLite + in-memory stores).
- **Live PostgreSQL Integration**: **NOT TESTED** (no PostgreSQL server running on this Windows host).
