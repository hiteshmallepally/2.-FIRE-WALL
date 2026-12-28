# Security Threat Model — Tool-Call Firewall (TCF)

## 1. Methodology & Risk Scoring
- **Methodology**: STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege).
- **Severity**: `Likelihood (Low/Med/High) × Impact (Low/Med/High)` -> `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.

## 2. Attacker Categories
1. Unauthenticated external attacker
2. Authenticated malicious user / organization member
3. Compromised organization administrator
4. Malicious or compromised AI agent / prompt-injected LLM
5. Compromised third-party tool or malicious MCP server
6. Attacker with stolen API key / JWT / refresh token
7. Attacker attempting cross-tenant access

## 3. Core Threat Register

| ID | Threat | STRIDE | Severity | Existing Control | Implementation |
|---|---|---|---|---|---|
| T-01 | Capability / Approval Replay | Spoofing / EoP | CRITICAL | Single-use JTI & nonce consumption | `src/core/capability.ts`, `firewall-engine/app/approvals/approval_binding.py` |
| T-02 | Cross-Tenant Data Access | Info Disclosure | CRITICAL | Server-side `tenantId` & PostgreSQL RLS | `src/core/pdp.ts`, `firewall-engine/app/database/rls.sql` |
| T-03 | SSRF to Cloud Metadata / Private IP | Tampering / Info | CRITICAL | Post-DNS IP validation & redirect block | `src/core/toctou.ts`, `firewall-engine/app/adapters/http_adapter.py` |
| T-04 | Path Traversal / Symlink Escape | Tampering / EoP | HIGH | `realpathSync` / `lstatSync` / `is_relative_to` | `src/core/toctou.ts`, `firewall-engine/app/tool_adapters/filesystem_adapter.py` |
| T-05 | Prompt Injection Tool Abuse | EoP | HIGH | Advisory detector + mandatory PDP/PEP | `src/core/pdp.ts`, `firewall-engine/app/security/prompt_injection/detector.py` |
| T-06 | Audit Log Tampering | Repudiation | HIGH | SHA-256 hash chaining | `firewall-engine/app/audit/hash_chain.py` |
