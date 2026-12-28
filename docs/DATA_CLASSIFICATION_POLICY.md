# Data Classification Policy

- **PUBLIC**: API docs, SDK examples.
- **INTERNAL**: Non-sensitive operational metadata, `/health` status.
- **CONFIDENTIAL**: Organization profiles, user emails, execution metadata, tool configs (tenant-isolated, encrypted at rest).
- **RESTRICTED**: Password hashes (`scrypt`/`Argon2id`), API keys, capability/refresh tokens, private keys, unredacted sensitive arguments (never logged, envelope-encrypted or hashed).
