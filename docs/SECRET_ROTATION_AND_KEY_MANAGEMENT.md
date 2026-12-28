# Secret Rotation and Key Management

- **Envelope Encryption**: `SecretsManager` (`src/secrets/manager.ts`) wraps per-secret Data Encryption Keys (DEKs) with `TCF_MASTER_KEY` using AES-256-GCM.
- **Rotation & Revocation**: `rotateSecret()` increments `keyVersion` and re-encrypts with a fresh DEK; `revokeSecret()` immediately blocks execution-time resolution.
- **API Keys & Tokens**: Stored as SHA-256 hashes; raw keys are displayed only once at creation.
