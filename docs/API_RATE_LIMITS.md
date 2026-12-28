# API Rate Limits and Quotas

- **Scopes**: Per-IP login rate limiting (`src/auth/service.ts`), per-tenant monthly tool-call quotas (`src/governance/service.ts`), and per-tenant/per-minute rate limiting (`firewall-engine/app/quotas/rate_limiter.py`).
- **Response**: HTTP `429` with structured JSON error; rate limits never bypass PDP/PEP authorization.
