import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Pool } from 'pg';

export function createPgPool(connectionString = process.env.DATABASE_URL): Pool {
  if (!connectionString) {
    throw new Error('DATABASE_URL must be configured for PostgreSQL');
  }
  return new Pool({
    connectionString,
    max: 20,
    connectionTimeoutMillis: 5000,
    idleTimeoutMillis: 30000,
  });
}

export async function runMigrations(
  pool: Pool,
  migrationsDir = path.join(process.cwd(), 'migrations')
): Promise<string[]> {
  const lockClient = await pool.connect();
  try {
    await lockClient.query('SELECT pg_advisory_lock(84729103)');
    await lockClient.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version TEXT PRIMARY KEY,
        checksum TEXT NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    const files = fs
      .readdirSync(migrationsDir)
      .filter((f) => f.endsWith('.sql'))
      .sort();

    const applied: string[] = [];
    for (const file of files) {
      const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
      const checksum = crypto.createHash('sha256').update(sql).digest('hex');
      const existing = await lockClient.query('SELECT checksum FROM schema_migrations WHERE version = $1', [file]);
      if (existing.rowCount && existing.rowCount > 0) {
        if (existing.rows[0].checksum !== checksum) {
          throw new Error(`Migration checksum mismatch for ${file}`);
        }
        continue;
      }

      await lockClient.query('BEGIN');
      try {
        await lockClient.query(sql);
        await lockClient.query('INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)', [file, checksum]);
        await lockClient.query('COMMIT');
        applied.push(file);
      } catch (err) {
        await lockClient.query('ROLLBACK');
        throw err;
      }
    }
    return applied;
  } finally {
    await lockClient.query('SELECT pg_advisory_unlock(84729103)').catch(() => {});
    lockClient.release();
  }
}

export class PostgresFirewallRepository {
  readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async ensureTenant(tenantId: string, name = tenantId): Promise<void> {
    await this.pool.query(
      'INSERT INTO tenants (id, name) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING',
      [tenantId, name]
    );
  }

  async upsertAgent(agent: {
    agentId: string;
    tenantId: string;
    status: string;
    allowedTools: string[];
    policyVersion: number;
  }): Promise<void> {
    await this.pool.query(
      `INSERT INTO agents (agent_id, tenant_id, status, allowed_tools, policy_version)
       VALUES ($1, $2, $3, $4::jsonb, $5)
       ON CONFLICT (agent_id) DO UPDATE SET
         status = EXCLUDED.status,
         allowed_tools = EXCLUDED.allowed_tools,
         policy_version = EXCLUDED.policy_version
       WHERE agents.tenant_id = EXCLUDED.tenant_id`,
      [agent.agentId, agent.tenantId, agent.status, JSON.stringify(agent.allowedTools), agent.policyVersion]
    );
  }

  async getAgent(agentId: string, tenantId: string) {
    const res = await this.pool.query(
      'SELECT agent_id, tenant_id, status, allowed_tools, policy_version FROM agents WHERE agent_id = $1 AND tenant_id = $2',
      [agentId, tenantId]
    );
    if (res.rowCount === 0) return undefined;
    const row = res.rows[0];
    return {
      agentId: row.agent_id as string,
      tenantId: row.tenant_id as string,
      status: row.status as 'active' | 'suspended' | 'revoked',
      allowedTools: row.allowed_tools as string[],
      policyVersion: Number(row.policy_version),
    };
  }

  async insertAuditLog(entry: {
    auditId: string;
    tenantId: string;
    correlationId: string;
    actorId: string;
    action: string;
    resource: string;
    outcome: string;
    details: Record<string, unknown>;
    timestamp: string;
  }): Promise<void> {
    await this.ensureTenant(entry.tenantId);
    await this.pool.query(
      `INSERT INTO audit_logs (audit_id, tenant_id, correlation_id, actor_id, action, resource, outcome, details, timestamp)
       VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::timestamptz)`,
      [
        entry.auditId,
        entry.tenantId,
        entry.correlationId,
        entry.actorId,
        entry.action,
        entry.resource,
        entry.outcome,
        JSON.stringify(entry.details),
        entry.timestamp,
      ]
    );
  }

  async listAuditLogs(tenantId: string, limit = 50): Promise<Array<Record<string, unknown>>> {
    const boundedLimit = Math.min(Math.max(1, Math.floor(limit)), 100);
    const res = await this.pool.query(
      'SELECT * FROM audit_logs WHERE tenant_id = $1 ORDER BY timestamp DESC LIMIT $2',
      [tenantId, boundedLimit]
    );
    return res.rows;
  }

  async upsertPolicyRule(rule: {
    id: string;
    tenantId: string;
    name: string;
    effect: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
    toolPattern: string;
    riskScore: number;
    priority: number;
    enabled: boolean;
    version: number;
  }): Promise<void> {
    await this.ensureTenant(rule.tenantId);
    await this.pool.query(
      `INSERT INTO policy_rules (id, tenant_id, name, effect, tool_pattern, risk_score, priority, enabled, version)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       ON CONFLICT (id) DO UPDATE SET
         name = EXCLUDED.name,
         effect = EXCLUDED.effect,
         tool_pattern = EXCLUDED.tool_pattern,
         risk_score = EXCLUDED.risk_score,
         priority = EXCLUDED.priority,
         enabled = EXCLUDED.enabled,
         version = EXCLUDED.version
       WHERE policy_rules.tenant_id = EXCLUDED.tenant_id`,
      [rule.id, rule.tenantId, rule.name, rule.effect, rule.toolPattern, rule.riskScore, rule.priority, rule.enabled, rule.version]
    );
  }

  async listPolicyRules(tenantId: string) {
    const res = await this.pool.query(
      'SELECT * FROM policy_rules WHERE tenant_id = $1 ORDER BY priority DESC',
      [tenantId]
    );
    return res.rows.map((r) => ({
      id: r.id as string,
      tenantId: r.tenant_id as string,
      name: r.name as string,
      effect: r.effect as 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL',
      toolPattern: r.tool_pattern as string,
      riskScore: Number(r.risk_score),
      priority: Number(r.priority),
      enabled: Boolean(r.enabled),
      version: Number(r.version),
    }));
  }

  async healthCheck(): Promise<boolean> {
    const res = await this.pool.query('SELECT 1 AS ok');
    return res.rows[0]?.ok === 1;
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}
