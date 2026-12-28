# Threat-to-Control-to-Test Traceability Matrix

| Threat ID | Control | Implementation | Automated Test | Observed Result |
|---|---|---|---|---|
| T-01 (Replay) | Single-use JTI | `src/core/capability.ts` | `tests/security/security.test.ts` | PASS (10/10 suite) |
| T-02 (Cross-tenant) | Tenant check | `src/core/pdp.ts` | `tests/security/security.test.ts` | PASS |
| T-03 (SSRF) | Post-DNS IP block | `src/core/toctou.ts` | `tests/security/security.test.ts` | PASS |
| T-04 (Path traversal) | `realpathSync` check | `src/core/toctou.ts` | `tests/security/security.test.ts` | PASS |
| T-05 (Prompt injection) | Payload pattern block | `src/core/pdp.ts` | `tests/security/security.test.ts` | PASS |
| T-06 (Audit tampering) | SHA-256 hash chain | `firewall-engine/app/audit/hash_chain.py` | `test_phase7_audit_reliability.py` | Not run on host (no Python) |
