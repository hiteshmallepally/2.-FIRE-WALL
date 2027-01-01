import type { Pool } from 'pg';
import {
  PLAN_CATALOG,
  type PlanTier,
  type ToolCallQuotaResult,
  type ToolCallQuotaService,
} from './service.ts';

export class PostgresGovernanceQuotaService
  implements ToolCallQuotaService {
  private readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async consumeToolCallQuota(
    tenantId: string
  ): Promise<ToolCallQuotaResult> {
    const client = await this.pool.connect();

    try {
      await client.query('BEGIN');

      // Lock the tenant row so concurrent requests cannot exceed its quota.
      const tenantResult = await client.query<{ plan_tier: PlanTier }>(
        'SELECT plan_tier FROM tenants WHERE id = $1 FOR UPDATE',
        [tenantId]
      );

      if (tenantResult.rowCount !== 1) {
        throw new Error('Tenant not found for quota enforcement');
      }

      const plan = tenantResult.rows[0].plan_tier;
      const limit = PLAN_CATALOG[plan].monthlyToolCalls;

      const usageResult = await client.query<{ used_calls: string }>(
        `SELECT used_calls
         FROM tenant_quota_usage
         WHERE tenant_id = $1
           AND usage_month = date_trunc('month', NOW() AT TIME ZONE 'UTC')::date`,
        [tenantId]
      );

      const currentUsed = Number(
        usageResult.rows[0]?.used_calls ?? 0
      );

      if (currentUsed >= limit) {
        await client.query('COMMIT');

        return {
          allowed: false,
          used: currentUsed,
          limit,
        };
      }

      const updated = await client.query<{ used_calls: string }>(
        `INSERT INTO tenant_quota_usage (
           tenant_id,
           usage_month,
           used_calls
         )
         VALUES (
           $1,
           date_trunc('month', NOW() AT TIME ZONE 'UTC')::date,
           1
         )
         ON CONFLICT (tenant_id, usage_month)
         DO UPDATE SET
           used_calls = tenant_quota_usage.used_calls + 1,
           updated_at = NOW()
         RETURNING used_calls`,
        [tenantId]
      );

      await client.query('COMMIT');

      return {
        allowed: true,
        used: Number(updated.rows[0].used_calls),
        limit,
      };
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }
}
