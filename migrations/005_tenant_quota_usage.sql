-- Migration 005: Persistent tenant plans and monthly tool-call quotas

ALTER TABLE tenants
ADD COLUMN IF NOT EXISTS plan_tier TEXT NOT NULL DEFAULT 'free';

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'tenants_plan_tier_check'
  ) THEN
    ALTER TABLE tenants
    ADD CONSTRAINT tenants_plan_tier_check
    CHECK (plan_tier IN ('free', 'pro', 'org'));
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS tenant_quota_usage (
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  usage_month DATE NOT NULL,
  used_calls BIGINT NOT NULL DEFAULT 0 CHECK (used_calls >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

  PRIMARY KEY (tenant_id, usage_month),
  CHECK (EXTRACT(DAY FROM usage_month) = 1)
);
