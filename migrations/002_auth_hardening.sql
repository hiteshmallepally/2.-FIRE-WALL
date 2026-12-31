-- Migration 002: Auth hardening fields for users and sessions
ALTER TABLE users ADD COLUMN IF NOT EXISTS verification_token_hash TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_code_hashes JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE sessions ADD COLUMN IF NOT EXISTS access_token_hash TEXT;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'owner';
CREATE INDEX IF NOT EXISTS idx_sessions_access_hash ON sessions (access_token_hash);
