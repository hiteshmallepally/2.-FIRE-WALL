# OWASP API Security Top 10 (2023 Edition) Mapping

| Risk | Component | Mitigation | Test / Status |
|---|---|---|---|
| API1: Broken Object Level Authorization | `pdp.ts`, `rls.sql` | Tenant-scoped queries + RLS | Tested (`security.test.ts`: PASS) |
| API2: Broken Authentication | `auth/service.ts`, `jwt_handler.py` | `scrypt`/`Argon2id`, MFA, token rotation | Tested (`core.test.ts`: PASS) |
| API3: Broken Object Property Auth | `enforcement_point.py` | Pydantic `extra="forbid"` | Implemented |
| API4: Unrestricted Resource Consumption | `rate_limiter.py`, `governance/service.ts` | Quotas, timeouts, payload limits | Tested (`core.test.ts`: PASS) |
| API5: Broken Function Level Auth | `permissions.py` | Centralized `ROLE_PERMISSIONS` RBAC | Implemented |
| API7: SSRF | `toctou.ts`, `http_adapter.py` | Post-DNS IP check, redirect block | Tested (`security.test.ts`: PASS) |
