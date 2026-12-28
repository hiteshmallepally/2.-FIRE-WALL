# Webhook Reliability Report

| Requirement | Status | Evidence & Files |
|---|---|---|
| Queued jobs never marked `DELIVERED` | **FIXED AND TESTED** | `src/webhooks/service.ts` (`dispatch()` sets `QUEUED`, `dispatchAsync()` sets `DELIVERED` only on `resp.ok`) |
| HMAC-SHA256 + timestamp + replay protection | **FIXED AND TESTED** | `src/webhooks/service.ts` (`signPayload()`, `verifySignature()` with `timingSafeEqual`), `tests/unit/core.test.ts` |
| SSRF & redirect blocking on webhook URLs | **FIXED AND TESTED** | `src/webhooks/service.ts` (`validateNetworkDestination()`, `redirect: 'error'`) |
| Durable PostgreSQL outbox & multi-worker retry | **NOT TESTED** | `firewall-engine/app/reliability/outbox.py` & `migrations/001_initial_postgresql.sql` (requires live PostgreSQL) |

## Delivery Semantics
Webhook delivery is **at-least-once**; consumers should deduplicate using `deliveryId` and verify `x-tcf-signature` + `x-tcf-timestamp`.
