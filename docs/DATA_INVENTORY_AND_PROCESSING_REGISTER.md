# Data Inventory and Processing Register

| Category | Classification | Storage | Purpose | Retention |
|---|---|---|---|---|
| User accounts & hashes | RESTRICTED | Auth store / PostgreSQL | Authentication | Until account closure |
| API keys & sessions | RESTRICTED | Auth store / PostgreSQL | Machine & session auth | Expiry / revocation |
| Audit events | CONFIDENTIAL | `tcf.db` / PostgreSQL | Security & compliance | Plan-based (7–365 days) |
| Secrets | RESTRICTED | `SecretsManager` (AES-256-GCM) | Tool execution | Until rotation/revocation |
