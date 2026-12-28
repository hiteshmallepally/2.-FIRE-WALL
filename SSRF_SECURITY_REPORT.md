# SSRF Security Report

| Control | Status | Evidence & Files |
|---|---|---|
| IPv4/IPv6 loopback, private, link-local, metadata blocking | **FIXED AND TESTED** | `src/core/toctou.ts` (`validateNetworkDestination()`, `isPrivateOrReservedIp()`), `tests/security/security.test.ts` |
| Webhook SSRF validation & redirect blocking (`redirect: 'error'`) | **FIXED AND TESTED** | `src/webhooks/service.ts` (`dispatchAsync()` calls `validateNetworkDestination()` with `redirect: 'error'`) |
| Python HTTPS-only & host allowlist + `follow_redirects=False` | **PARTIALLY FIXED** | `firewall-engine/app/adapters/http_adapter.py` (Python `pytest` not run on this host) |
| Socket-level DNS-pinning transport / egress proxy | **NOT TESTED** | Standard `fetch()` / `httpx` may re-resolve DNS; production requires an egress proxy or custom socket-pinned agent |
