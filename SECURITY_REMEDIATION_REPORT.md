# Security Remediation Report

| Vulnerability | Status | Evidence & Files |
|---|---|---|
| Unauthenticated `GET /v1/audit`, `GET /v1/policies`, `POST /v1/agents` | **FIXED AND TESTED** | `src/api/server.ts`, `tests/security/remediation.test.ts` (15/15 passing) |
| Production `SecretsManager` dev-key fallback | **FIXED AND TESTED** | `src/secrets/manager.ts`, `tests/security/remediation.test.ts` |
| Python dev identity headers (`X-User-Id`, `X-Tenant-Id`) | **PARTIALLY FIXED** | Replaced with `get_verified_identity()` in `firewall-engine/app/main.py` (Python `pytest` not run on this host) |
| Webhook false `DELIVERED` status | **FIXED AND TESTED** | `dispatch()` now queues (`QUEUED`), `dispatchAsync()` performs real `fetch()` in `src/webhooks/service.ts` |
| Refresh-token rotation access-token registration | **FIXED AND TESTED** | `rotateRefreshToken()` registers new `accessToken` in `src/auth/service.ts` |
| PostgreSQL production persistence & container sandbox | **NOT TESTED** | `tcf.db` (SQLite) used locally; PostgreSQL/Redis/container sandbox require cloud/Docker runtime |
