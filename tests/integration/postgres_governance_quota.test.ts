import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, describe, it } from 'node:test';

import { createPgPool, runMigrations } from '../../src/db/postgres.ts';
import { PostgresGovernanceQuotaService } from '../../src/governance/postgres_quota_service.ts';

describe(
    'PostgreSQL governance quota integration',
    { skip: !process.env.DATABASE_URL },
    () => {
        const tenantIds: string[] = [];

        const pool = createPgPool();
        const quota = new PostgresGovernanceQuotaService(pool);

        async function createTenant(): Promise<string> {
            const tenantId = `quota-${crypto.randomUUID()}`;
            tenantIds.push(tenantId);

            await pool.query(
                'INSERT INTO tenants (id, name) VALUES ($1, $2)',
                [tenantId, 'Quota Integration Test']
            );

            return tenantId;
        }

        before(async () => {
            await runMigrations(pool);
        });

        after(async () => {
            try {
                for (const tenantId of tenantIds) {
                    await pool.query(
                        'DELETE FROM tenants WHERE id = $1',
                        [tenantId]
                    );
                }
            } finally {
                await pool.end();
            }
        });

        it('isolates quota usage between tenants', async () => {
            const tenantA = await createTenant();
            const tenantB = await createTenant();

            const resultA = await quota.consumeToolCallQuota(tenantA);
            const resultB = await quota.consumeToolCallQuota(tenantB);

            assert.equal(resultA.allowed, true);
            assert.equal(resultA.used, 1);

            assert.equal(resultB.allowed, true);
            assert.equal(resultB.used, 1);

            const stored = await pool.query(
                `SELECT tenant_id, used_calls
                 FROM tenant_quota_usage
                 WHERE tenant_id IN ($1, $2)`,
                [tenantA, tenantB]
            );

            assert.equal(stored.rowCount, 2);
            assert.ok(
                stored.rows.every(row => Number(row.used_calls) === 1)
            );
        });

        it('increments monthly usage and blocks calls at the quota limit', async () => {
            const tenantId = await createTenant();

            await pool.query(
                `INSERT INTO tenant_quota_usage (
                    tenant_id, usage_month, used_calls
                 )
                 VALUES (
                    $1,
                    date_trunc('month', NOW() AT TIME ZONE 'UTC')::date,
                    998
                 )`,
                [tenantId]
            );

            const first = await quota.consumeToolCallQuota(tenantId);
            const second = await quota.consumeToolCallQuota(tenantId);
            const third = await quota.consumeToolCallQuota(tenantId);

            assert.deepEqual(first, {
                allowed: true,
                used: 999,
                limit: 1000,
            });

            assert.deepEqual(second, {
                allowed: true,
                used: 1000,
                limit: 1000,
            });

            assert.deepEqual(third, {
                allowed: false,
                used: 1000,
                limit: 1000,
            });
        });

        it('starts a fresh quota in the new month', async () => {
            const tenantId = await createTenant();

            await pool.query(
                `INSERT INTO tenant_quota_usage (
                    tenant_id, usage_month, used_calls
                 )
                 SELECT
                    $1,
                    (date_trunc('month', NOW() AT TIME ZONE 'UTC')
                     - INTERVAL '1 month')::date,
                    1000`,
                [tenantId]
            );

            const result = await quota.consumeToolCallQuota(tenantId);

            assert.equal(result.allowed, true);
            assert.equal(result.used, 1);
            assert.equal(result.limit, 1000);

            const history = await pool.query(
                `SELECT usage_month, used_calls
                 FROM tenant_quota_usage
                 WHERE tenant_id = $1
                 ORDER BY usage_month`,
                [tenantId]
            );

            assert.equal(history.rowCount, 2);
            assert.equal(Number(history.rows[0].used_calls), 1000);
            assert.equal(Number(history.rows[1].used_calls), 1);
        });

        it('prevents concurrent requests from exceeding the quota', async () => {
            const tenantId = await createTenant();

            await pool.query(
                `INSERT INTO tenant_quota_usage (
                    tenant_id, usage_month, used_calls
                 )
                 VALUES (
                    $1,
                    date_trunc('month', NOW() AT TIME ZONE 'UTC')::date,
                    995
                 )`,
                [tenantId]
            );

            const results = await Promise.all(
                Array.from(
                    { length: 10 },
                    () => quota.consumeToolCallQuota(tenantId)
                )
            );

            const allowed = results.filter(result => result.allowed);
            const denied = results.filter(result => !result.allowed);

            assert.equal(allowed.length, 5);
            assert.equal(denied.length, 5);

            const stored = await pool.query(
                `SELECT used_calls
                 FROM tenant_quota_usage
                 WHERE tenant_id = $1
                   AND usage_month =
                     date_trunc('month', NOW() AT TIME ZONE 'UTC')::date`,
                [tenantId]
            );

            assert.equal(Number(stored.rows[0].used_calls), 1000);
        });

        it('rejects quota consumption for an unknown tenant', async () => {
            const unknownTenant = `missing-${crypto.randomUUID()}`;

            await assert.rejects(
                () => quota.consumeToolCallQuota(unknownTenant),
                /Tenant not found/
            );
        });
    }
);