-- Migration 004: Persistent broker nonce replay protection

CREATE TABLE IF NOT EXISTS broker_nonce_replay (
  nonce TEXT PRIMARY KEY
    CHECK (nonce ~ '^[a-f0-9]{32}$'),

  expires_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_broker_nonce_replay_expiry
  ON broker_nonce_replay (expires_at_ms);