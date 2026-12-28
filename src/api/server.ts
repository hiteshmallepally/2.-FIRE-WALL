import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { CapabilityManager } from '../core/capability.ts';
import { PolicyDecisionPoint, type AgentContext } from '../core/pdp.ts';
import { PolicyEnforcementPoint } from '../core/pep.ts';
import type { PolicyRule, ToolCallRequest } from '../core/types.ts';
import { AuthService } from '../auth/service.ts';
import { SecretsManager } from '../secrets/manager.ts';
import { GovernanceService } from '../governance/service.ts';
import { IncidentService } from '../incidents/service.ts';
import { WebhookService } from '../webhooks/service.ts';
import { MetricsCollector, StructuredLogger } from '../observability/logger.ts';
import { FirewallDatabase } from '../db/database.ts';
import { McpFirewallGateway, type McpJsonRpcRequest } from '../mcp/gateway.ts';

export class ToolCallFirewallApp {
  readonly db = new FirewallDatabase();
  readonly capabilities = new CapabilityManager();
  readonly pdp = new PolicyDecisionPoint(this.capabilities);
  readonly pep = new PolicyEnforcementPoint(this.capabilities);
  readonly mcp = new McpFirewallGateway(this.pdp, this.pep);
  readonly auth = new AuthService();
  readonly secrets = new SecretsManager();
  readonly governance = new GovernanceService();
  readonly incidents = new IncidentService();
  readonly webhooks = new WebhookService();
  readonly logger = new StructuredLogger();
  readonly metrics = new MetricsCollector();

  readonly agents = new Map<string, AgentContext>();
  readonly rules: PolicyRule[] = [];

  constructor() {
    this.pep.registerTool('echo', async (args) => ({ echoed: args }));
  }

  createHttpServer(): http.Server {
    return http.createServer(async (req, res) => {
      const correlationId = (req.headers['x-correlation-id'] as string) ?? crypto.randomUUID();
      res.setHeader('x-correlation-id', correlationId);
      res.setHeader('content-type', 'application/json');

      const url = new URL(req.url ?? '/', 'http://localhost');
      const method = req.method ?? 'GET';

      try {
        if (method === 'GET' && (url.pathname === '/' || url.pathname === '/dashboard')) {
          const html = fs.readFileSync(path.join(process.cwd(), 'frontend', 'index.html'), 'utf8');
          res.setHeader('content-type', 'text/html; charset=utf-8');
          res.writeHead(200);
          res.end(html);
          return;
        }

        if (method === 'GET' && url.pathname === '/health') {
          res.writeHead(200);
          res.end(
            JSON.stringify({
              status: 'ok',
              database: this.db.healthCheck() ? 'connected' : 'error',
              metrics: this.metrics.snapshot(),
            })
          );
          return;
        }

        const body = await this.readJsonBody(req);

        if (method === 'POST' && url.pathname === '/v1/auth/register') {
          const generatedTenantId = `org-${crypto.randomUUID().slice(0, 8)}`;
          const out = this.auth.register(String(body.email), String(body.password), generatedTenantId, 'owner');
          res.writeHead(201);
          res.end(JSON.stringify({ ...out, tenantId: generatedTenantId }));
          return;
        }

        if (method === 'POST' && url.pathname === '/v1/auth/login') {
          const out = this.auth.login(String(body.email), String(body.password), req.socket.remoteAddress ?? '127.0.0.1', body.totpCode as string | undefined);
          res.writeHead(200);
          res.end(JSON.stringify(out));
          return;
        }

        // All other /v1/* routes require verified authentication
        const principal = this.authenticateRequest(req);
        if (!principal) {
          res.writeHead(401);
          res.end(JSON.stringify({ error: 'Authentication required' }));
          return;
        }

        if (method === 'POST' && url.pathname === '/v1/agents') {
          const agent = {
            agentId: String(body.agentId ?? crypto.randomUUID()),
            tenantId: principal.tenantId,
            status: (body.status as 'active' | 'suspended' | 'revoked') ?? 'active',
            allowedTools: Array.isArray(body.allowedTools) ? (body.allowedTools as string[]) : ['echo'],
            policyVersion: Number(body.policyVersion ?? 1),
          };
          this.db.upsertAgent(agent);
          this.agents.set(agent.agentId, agent);
          res.writeHead(201);
          res.end(JSON.stringify(agent));
          return;
        }

        if (method === 'GET' && url.pathname === '/v1/audit') {
          res.writeHead(200);
          res.end(JSON.stringify({ logs: this.db.listAuditLogs(principal.tenantId) }));
          return;
        }

        if (method === 'GET' && url.pathname === '/v1/policies') {
          res.writeHead(200);
          res.end(JSON.stringify({ policies: this.db.listPolicyRules(principal.tenantId) }));
          return;
        }

        if (method === 'POST' && url.pathname === '/v1/policies') {
          if (principal.role !== 'owner' && principal.role !== 'admin') {
            res.writeHead(403);
            res.end(JSON.stringify({ error: 'Insufficient permissions to manage policies' }));
            return;
          }
          const rule = {
            id: String(body.id ?? crypto.randomUUID()),
            tenantId: principal.tenantId,
            name: String(body.name ?? 'Unnamed rule'),
            effect: (body.effect as 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL') ?? 'BLOCK',
            toolPattern: String(body.toolPattern ?? '*'),
            riskScore: Number(body.riskScore ?? 50),
            priority: Number(body.priority ?? 100),
            enabled: body.enabled !== false,
            version: Number(body.version ?? 1),
          };
          this.db.upsertPolicyRule(rule);
          res.writeHead(201);
          res.end(JSON.stringify(rule));
          return;
        }

        if (method === 'POST' && url.pathname === '/v1/firewall/evaluate') {
          this.metrics.inc('firewall.evaluate');
          const toolReq: ToolCallRequest = {
            ...(body as unknown as ToolCallRequest),
            tenantId: principal.tenantId,
            userId: principal.userId,
          };
          const agent = this.db.getAgent(toolReq.agentId) ?? this.agents.get(toolReq.agentId);
          if (!agent || agent.tenantId !== principal.tenantId) {
            res.writeHead(404);
            res.end(JSON.stringify({ error: 'Agent not found' }));
            return;
          }
          const dbRules = this.db.listPolicyRules(principal.tenantId);
          const decision = this.pdp.evaluate(toolReq, agent, [...dbRules, ...this.rules], true);
          const audit = this.governance.recordAudit({
            tenantId: principal.tenantId,
            correlationId,
            actorId: toolReq.agentId,
            action: 'firewall.evaluate',
            resource: toolReq.toolName,
            outcome: decision.effect,
            details: { decisionId: decision.decisionId, riskLevel: decision.riskLevel },
          });
          this.db.insertAuditLog(audit);
          res.writeHead(200);
          res.end(JSON.stringify(decision));
          return;
        }

        if (method === 'POST' && url.pathname === '/v1/firewall/execute') {
          this.metrics.inc('firewall.execute');
          const { request: rawReq, capabilityToken } = body as { request: ToolCallRequest; capabilityToken: string };
          const toolReq: ToolCallRequest = {
            ...rawReq,
            tenantId: principal.tenantId,
            userId: principal.userId,
          };
          const quota = this.governance.consumeToolCallQuota(principal.tenantId);
          if (!quota.allowed) {
            res.writeHead(429);
            res.end(JSON.stringify({ error: 'Monthly tool-call quota exceeded', quota }));
            return;
          }
          const record = await this.pep.execute(
            toolReq,
            capabilityToken,
            () => {
              const a = this.db.getAgent(toolReq.agentId) ?? this.agents.get(toolReq.agentId);
              return a && a.tenantId === principal.tenantId ? a : undefined;
            },
            { allowedWorkspaceRoot: process.cwd() }
          );
          res.writeHead(record.state === 'SUCCEEDED' ? 200 : 403);
          res.end(JSON.stringify(record));
          return;
        }

        if (method === 'POST' && url.pathname === '/v1/approvals/resolve') {
          if (principal.role !== 'owner' && principal.role !== 'admin') {
            res.writeHead(403);
            res.end(JSON.stringify({ error: 'Insufficient permissions to resolve approvals' }));
            return;
          }
          const resolved = this.governance.resolveApproval(
            principal.tenantId,
            String(body.approvalId),
            body.decision as 'APPROVED' | 'REJECTED',
            principal.userId
          );
          let capabilityToken: string | undefined;
          if (resolved.status === 'APPROVED') {
            const agent = this.db.getAgent(resolved.agentId) ?? this.agents.get(resolved.agentId);
            capabilityToken = this.capabilities.issue({
              tenantId: resolved.tenantId,
              agentId: resolved.agentId,
              userId: resolved.reviewedBy ?? principal.userId,
              toolName: resolved.toolName,
              argsHash: resolved.argsHash,
              policyVersion: agent?.policyVersion ?? 1,
            });
          }
          res.writeHead(200);
          res.end(JSON.stringify({ approval: resolved, capabilityToken }));
          return;
        }

        if (method === 'POST' && url.pathname === '/v1/mcp') {
          const agentId = String(body.agentId ?? '');
          const agent = this.db.getAgent(agentId) ?? this.agents.get(agentId);
          if (!agent || agent.tenantId !== principal.tenantId) {
            res.writeHead(404);
            res.end(JSON.stringify({ error: 'Agent not found' }));
            return;
          }
          const rules = this.db.listPolicyRules(principal.tenantId);
          const rpc = body.rpc as McpJsonRpcRequest;
          const out = await this.mcp.handleRequest(rpc, {
            tenantId: principal.tenantId,
            agent,
            userId: principal.userId,
            rules: [...rules, ...this.rules],
            allowedWorkspaceRoot: process.cwd(),
          });
          res.writeHead(200);
          res.end(JSON.stringify(out));
          return;
        }

        if (method === 'POST' && url.pathname === '/v1/approvals/resolve') {
          const resolved = this.governance.resolveApproval(
            String(body.tenantId ?? 'default'),
            String(body.approvalId),
            body.decision as 'APPROVED' | 'REJECTED',
            String(body.reviewerId ?? 'admin')
          );
          let capabilityToken: string | undefined;
          if (resolved.status === 'APPROVED') {
            const agent = this.db.getAgent(resolved.agentId) ?? this.agents.get(resolved.agentId);
            capabilityToken = this.capabilities.issue({
              tenantId: resolved.tenantId,
              agentId: resolved.agentId,
              userId: resolved.reviewedBy ?? 'admin',
              toolName: resolved.toolName,
              argsHash: resolved.argsHash,
              policyVersion: agent?.policyVersion ?? 1,
            });
          }
          res.writeHead(200);
          res.end(JSON.stringify({ approval: resolved, capabilityToken }));
          return;
        }

        if (method === 'POST' && url.pathname === '/v1/mcp') {
          const tenantId = String(body.tenantId ?? 'default');
          const agentId = String(body.agentId ?? '');
          const userId = String(body.userId ?? 'mcp-user');
          const agent = this.db.getAgent(agentId) ?? this.agents.get(agentId);
          if (!agent) {
            res.writeHead(404);
            res.end(JSON.stringify({ error: 'Agent not found' }));
            return;
          }
          const rules = this.db.listPolicyRules(tenantId);
          const rpc = body.rpc as McpJsonRpcRequest;
          const out = await this.mcp.handleRequest(rpc, {
            tenantId,
            agent,
            userId,
            rules: [...rules, ...this.rules],
            allowedWorkspaceRoot: process.cwd(),
          });
          res.writeHead(200);
          res.end(JSON.stringify(out));
          return;
        }

        res.writeHead(404);
        res.end(JSON.stringify({ error: 'Not found' }));
      } catch (err) {
        this.logger.log('error', 'http.error', { correlationId, message: (err as Error).message });
        res.writeHead(400);
        res.end(JSON.stringify({ error: (err as Error).message }));
      }
    });
  }

  private authenticateRequest(req: http.IncomingMessage): { userId: string; tenantId: string; role: string } | null {
    const authHeader = req.headers['authorization'];
    if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
      return this.auth.verifyAccessToken(authHeader.slice(7).trim());
    }
    const apiKey = req.headers['x-api-key'];
    if (typeof apiKey === 'string') {
      const rec = this.auth.verifyApiKey(apiKey.trim());
      if (rec) return { userId: rec.id, tenantId: rec.tenantId, role: 'service_account' };
    }
    return null;
  }

  private readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        if (chunks.length === 0) return resolve({});
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>);
        } catch {
          reject(new Error('Invalid JSON body'));
        }
      });
      req.on('error', reject);
    });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT ?? 8080);
  const app = new ToolCallFirewallApp();
  app.createHttpServer().listen(port, () => {
    app.logger.log('info', 'server.started', { port });
  });
}
