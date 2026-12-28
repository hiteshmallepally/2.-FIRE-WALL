# Security Test Report

| Test Case | Expected | Actual | Status |
|---|---|---|---|
| Capability token replay (`tests/security/security.test.ts`) | Blocked on reuse | `state === "BLOCKED"` | PASS |
| Cross-tenant agent access | Blocked | `effect === "BLOCK"` | PASS |
| Prompt injection payload | Blocked (`CRITICAL`) | `effect === "BLOCK"` | PASS |
| SSRF to `127.0.0.1` & `169.254.169.254` | Blocked | `safe === false` | PASS |
| Path traversal (`../../etc/passwd`) | Blocked | `safe === false` | PASS |
| Refresh token reuse (`tests/unit/core.test.ts`) | Session revoked | Throws & revokes | PASS |
| Envelope-encrypted secret rotation & revocation | Revoked secret fails | Throws on resolve | PASS |
