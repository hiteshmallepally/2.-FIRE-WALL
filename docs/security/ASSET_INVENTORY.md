# Protected Asset Inventory

| Asset | Confidentiality | Integrity | Availability | Business Impact |
|---|---|---|---|---|
| Password Hashes (`scrypt` / `Argon2id`) | CRITICAL | CRITICAL | HIGH | Account takeover |
| JWT / Refresh Tokens / API Keys | CRITICAL | CRITICAL | HIGH | Unauthorized API & tool access |
| Capability Tokens & Approval Nonces | CRITICAL | CRITICAL | MEDIUM | Unauthorized tool execution |
| Policy Definitions & Versions | HIGH | CRITICAL | HIGH | Security bypass |
| Audit Logs & Hash Chains | HIGH | CRITICAL | HIGH | Forensic loss |
| Tenant Data & Secrets (`SecretsManager`) | CRITICAL | CRITICAL | HIGH | Cross-tenant breach |
