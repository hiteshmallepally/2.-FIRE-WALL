# Disaster Recovery Plan — Tool-Call Firewall

## 1. Backup & Restore Procedures
- **Database & Audit Logs**: Automated daily encrypted snapshots (AES-256-GCM / KMS-managed).
- **Secret Rotation**: Rotate `TCF_MASTER_KEY` and `TCF_CAPABILITY_SECRET` via `SecretsManager.rotateSecret()` and re-issue short-lived capabilities (30s TTL).
- **Deployment Rollback**: Revert container image tag in `docker-compose.yml` / cloud orchestrator and re-run `/health` smoke test.

## 2. Restore Test Status
- **Non-production restore test**: `NOT_TESTED` in this local workspace (in-memory store used for local dev; external PostgreSQL/Redis backup restore must be verified in staging before production).
