-- Migration 003: Auth integrity, composite tenant/user FK, and persistent rate limits
ALTER TABLE users ADD CONSTRAINT uq_users_id_tenant UNIQUE (id, tenant_id);

ALTER TABLE sessions DROP CONSTRAINT IF EXISTS fk_sessions_user_tenant;
ALTER TABLE sessions
  ADD CONSTRAINT fk_sessions_user_tenant
  FOREIGN KEY (user_id, tenant_id) REFERENCES users (id, tenant_id) ON DELETE CASCADE;

CREATE TABLE IF NOT EXISTS login_rate_limits (
  ip_address TEXT PRIMARY KEY,
  attempt_count INTEGER NOT NULL DEFAULT 0,
  reset_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS refresh_token_history (
  token_hash TEXT PRIMARY KEY,
  session_id UUID NOT NULL REFERENCES sessions (session_id) ON DELETE CASCADE,
  consumed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
