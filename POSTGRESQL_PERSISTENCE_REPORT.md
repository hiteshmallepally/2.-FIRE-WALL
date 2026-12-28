# PostgreSQL Persistence Report

## 1. Current Storage Audit

| Module | Current Storage | Target Production Storage | Status |
|---|---|---|---|
| `src/db/database.ts` (`agents`, `policy_rules`, `audit_logs`) | SQLite (`tcf.db` WAL) | PostgreSQL (`migrations/001_initial_postgresql.sql`) | Schema ready; **NOT TESTED** against live PostgreSQL |
| `src/auth/service.ts` (`users`, `sessions`, `apiKeys`) | In-memory `Map` | PostgreSQL `users`, `sessions`, `api_keys` | **NOT TESTED** (in-memory in local Node runtime) |
| `src/governance/service.ts` (`approvals`, `quotas`) | In-memory `Map` | PostgreSQL `approvals` | **NOT TESTED** |
| `firewall-engine/app/database/rls.sql` | PostgreSQL RLS DDL | PostgreSQL 16 (`firewall-engine/docker-compose.yml`) | **NOT TESTED** on host |

## 2. Migration & Setup
Apply `migrations/001_initial_postgresql.sql` and `firewall-engine/app/database/rls.sql` against a PostgreSQL 16 instance:
```bash
psql "$DATABASE_URL" -f migrations/001_initial_postgresql.sql
psql "$DATABASE_URL" -f firewall-engine/app/database/rls.sql
```
