# Threat Detection Security Report

| Signal / Detection | Logic & Implementation | Severity | Expected Response | Test Evidence |
|---|---|---|---|---|
| Prompt Injection & Secret Extraction | Regex/pattern inspection (`src/core/pdp.ts`, `detector.py`) | CRITICAL | `BLOCK` + Risk Score `>= 95` | `tests/security/security.test.ts` — **PASS** |
| Capability Replay | Single-use JTI tracking (`src/core/capability.ts`) | CRITICAL | `BLOCK` (`state: BLOCKED`) | `tests/security/security.test.ts` — **PASS** |
| Refresh-Token Reuse | Hash mismatch revokes session (`src/auth/service.ts`) | HIGH | Session revoked | `tests/unit/core.test.ts` — **PASS** |
| Cross-Tenant Access | Verified `principal.tenantId` check (`src/api/server.ts`, `src/core/pdp.ts`) | CRITICAL | `404` / `BLOCK` | `tests/security/remediation.test.ts` — **PASS** |
| SSRF / Path Traversal | Post-DNS IP check & `realpathSync` (`src/core/toctou.ts`) | CRITICAL | `BLOCK` | `tests/security/security.test.ts` — **PASS** |
| Incident Correlation | Deduplication by `(tenant_id, category)` (`IncidentManager`, `IncidentService`) | HIGH | Incident created/incremented | `tests/unit/core.test.ts` — **PASS** |

## Limitations
- Rule-based prompt-injection detection is advisory and cannot detect all novel/encoded attacks; deterministic PDP/PEP and human approvals remain authoritative.
- ML-based anomaly detection is **NOT IMPLEMENTED**.
