import { DatabaseSync } from 'node:sqlite';
import path from 'node:path';
import { createPgPool, PostgresFirewallRepository, runMigrations } from './postgres.ts';

export interface FirewallStore {
  upsertAgent(agent: {
    agentId: string;
    tenantId: string;
    status: string;
    allowedTools: string[];
    policyVersion: number;
  }): Promise<void> | void;
  getAgent(
    agentId: string,
    tenantId?: string
  ): Promise<{
    agentId: string;
    tenantId: string;
    status: 'active' | 'suspended' | 'revoked';
    allowedTools: string[];
    policyVersion: number;
  } | undefined> | {
    agentId: string;
    tenantId: string;
    status: 'active' | 'suspended' | 'revoked';
    allowedTools: string[];
    policyVersion: number;
  } | undefined;
  insertAuditLog(entry: {
    auditId: string;
    tenantId: string;
    correlationId: string;
    actorId: string;
    action: string;
    resource: string;
    outcome: string;
    details: Record<string, unknown>;
    timestamp: string;
  }): Promise<void> | void;
  listAuditLogs(tenantId: string, limit?: number): Promise<Array<Record<string, unknown>>> | Array<Record<string, unknown>>;
  upsertPolicyRule(rule: {
    id: string;
    tenantId: string;
    name: string;
    effect: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
    toolPattern: string;
    riskScore: number;
    priority: number;
    enabled: boolean;
    version: number;
  }): Promise<void> | void;
  listPolicyRules(tenantId: string): Promise<Array<{
    id: string;
    tenantId: string;
    name: string;
    effect: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
    toolPattern: string;
    riskScore: number;
    priority: number;
    enabled: boolean;
    version: number;
  }>> | Array<{
    id: string;
    tenantId: string;
    name: string;
    effect: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
    toolPattern: string;
    riskScore: number;
    priority: number;
    enabled: boolean;
    version: number;
  }>;
  healthCheck(): Promise<boolean> | boolean;
  close?(): Promise<void>;
}

export async function createFirewallStore(): Promise<FirewallStore> {
  if (process.env.DATABASE_URL) {
    const pool = createPgPool(process.env.DATABASE_URL);
    await runMigrations(pool);
    return new PostgresFirewallRepository(pool);
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error('DATABASE_URL must be configured in production (SQLite fallback disabled)');
  }
  return new FirewallDatabase();
}

export class FirewallDatabase {
  readonly db: DatabaseSync;

  constructor(dbPath = process.env.TCF_DB_PATH ?? path.join(process.cwd(), 'tcf.db')) {
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.migrate();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS agents (
        agent_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        status TEXT NOT NULL,
        allowed_tools TEXT NOT NULL,
        policy_version INTEGER NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS policy_rules (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        name TEXT NOT NULL,
        effect TEXT NOT NULL,
        tool_pattern TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        priority INTEGER NOT NULL,
        enabled INTEGER NOT NULL,
        version INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_logs (
        audit_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        correlation_id TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        action TEXT NOT NULL,
        resource TEXT NOT NULL,
        outcome TEXT NOT NULL,
        details TEXT NOT NULL,
        timestamp TEXT NOT NULL
      );
    `);
  }

  upsertAgent(agent: {
    agentId: string;
    tenantId: string;
    status: string;
    allowedTools: string[];
    policyVersion: number;
  }): void {
    const stmt = this.db.prepare(`
      INSERT INTO agents (agent_id, tenant_id, status, allowed_tools, policy_version, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(agent_id) DO UPDATE SET
        status = excluded.status,
        allowed_tools = excluded.allowed_tools,
        policy_version = excluded.policy_version
    `);
    stmt.run(
      agent.agentId,
      agent.tenantId,
      agent.status,
      JSON.stringify(agent.allowedTools),
      agent.policyVersion,
      new Date().toISOString()
    );
  }

  getAgent(agentId: string): {
    agentId: string;
    tenantId: string;
    status: 'active' | 'suspended' | 'revoked';
    allowedTools: string[];
    policyVersion: number;
  } | undefined {
    const row = this.db
      .prepare('SELECT agent_id, tenant_id, status, allowed_tools, policy_version FROM agents WHERE agent_id = ?')
      .get(agentId) as
      | { agent_id: string; tenant_id: string; status: 'active' | 'suspended' | 'revoked'; allowed_tools: string; policy_version: number }
      | undefined;
    if (!row) return undefined;
    return {
      agentId: row.agent_id,
      tenantId: row.tenant_id,
      status: row.status,
      allowedTools: JSON.parse(row.allowed_tools) as string[],
      policyVersion: row.policy_version,
    };
  }

  insertAuditLog(entry: {
    auditId: string;
    tenantId: string;
    correlationId: string;
    actorId: string;
    action: string;
    resource: string;
    outcome: string;
    details: Record<string, unknown>;
    timestamp: string;
  }): void {
    this.db
      .prepare(
        'INSERT INTO audit_logs (audit_id, tenant_id, correlation_id, actor_id, action, resource, outcome, details, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
      )
      .run(
        entry.auditId,
        entry.tenantId,
        entry.correlationId,
        entry.actorId,
        entry.action,
        entry.resource,
        entry.outcome,
        JSON.stringify(entry.details),
        entry.timestamp
      );
  }

  listAuditLogs(tenantId: string, limit = 50): Array<Record<string, unknown>> {
    return this.db
      .prepare('SELECT * FROM audit_logs WHERE tenant_id = ? ORDER BY timestamp DESC LIMIT ?')
      .all(tenantId, limit) as Array<Record<string, unknown>>;
  }

  upsertPolicyRule(rule: {
    id: string;
    tenantId: string;
    name: string;
    effect: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
    toolPattern: string;
    riskScore: number;
    priority: number;
    enabled: boolean;
    version: number;
  }): void {
    this.db
      .prepare(`
        INSERT INTO policy_rules (id, tenant_id, name, effect, tool_pattern, risk_score, priority, enabled, version)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          name = excluded.name,
          effect = excluded.effect,
          tool_pattern = excluded.tool_pattern,
          risk_score = excluded.risk_score,
          priority = excluded.priority,
          enabled = excluded.enabled,
          version = excluded.version
      `)
      .run(
        rule.id,
        rule.tenantId,
        rule.name,
        rule.effect,
        rule.toolPattern,
        rule.riskScore,
        rule.priority,
        rule.enabled ? 1 : 0,
        rule.version
      );
  }

  listPolicyRules(tenantId: string): Array<{
    id: string;
    tenantId: string;
    name: string;
    effect: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
    toolPattern: string;
    riskScore: number;
    priority: number;
    enabled: boolean;
    version: number;
  }> {
    const rows = this.db
      .prepare('SELECT * FROM policy_rules WHERE tenant_id = ? ORDER BY priority DESC')
      .all(tenantId) as Array<{
      id: string;
      tenant_id: string;
      name: string;
      effect: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
      tool_pattern: string;
      risk_score: number;
      priority: number;
      enabled: number;
      version: number;
    }>;
    return rows.map((r) => ({
      id: r.id,
      tenantId: r.tenant_id,
      name: r.name,
      effect: r.effect,
      toolPattern: r.tool_pattern,
      riskScore: r.risk_score,
      priority: r.priority,
      enabled: r.enabled === 1,
      version: r.version,
    }));
  }

  healthCheck(): boolean {
    const row = this.db.prepare('SELECT 1 AS ok').get() as { ok: number } | undefined;
    return row?.ok === 1;
  }
}
