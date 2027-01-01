
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import {
  createContainerExecutorFromEnvironment,
} from '../isolation/container_executor_factory.ts';

import { CapabilityManager } from '../core/capability.ts';
import {
  PolicyDecisionPoint,
  type AgentContext,
} from '../core/pdp.ts';
import { PolicyEnforcementPoint } from '../core/pep.ts';
import type {
  PolicyRule,
  ToolCallRequest,
} from '../core/types.ts';

import { AuthService } from '../auth/service.ts';
import { SecretsManager } from '../secrets/manager.ts';
import { GovernanceService, type ToolCallQuotaService } from '../governance/service.ts';
import { PostgresGovernanceQuotaService } from '../governance/postgres_quota_service.ts';
import { IncidentService } from '../incidents/service.ts';
import { WebhookService } from '../webhooks/service.ts';

import {
  MetricsCollector,
  StructuredLogger,
} from '../observability/logger.ts';

import {
  createFirewallStore,
  FirewallDatabase,
  type FirewallStore,
} from '../db/database.ts';

import { PostgresFirewallRepository } from '../db/postgres.ts';
import { PostgresAuthRepository } from '../auth/postgres_repository.ts';

import {
  McpFirewallGateway,
  type McpJsonRpcRequest,
} from '../mcp/gateway.ts';

import type { ContainerExecutor } from '../isolation/types.ts';
import { TRUSTED_CONTAINER_TOOLS } from '../isolation/trusted_tool_definitions.ts';

function isRecord(
  value: unknown
): value is Record<string, unknown> {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value)
  );
}

function isMcpJsonRpcRequest(
  value: unknown
): value is McpJsonRpcRequest {
  if (!isRecord(value)) return false;

  if (value.jsonrpc !== '2.0') return false;

  if (
    typeof value.id !== 'string' &&
    (
      typeof value.id !== 'number' ||
      !Number.isFinite(value.id)
    )
  ) {
    return false;
  }

  if (
    value.method !== 'tools/list' &&
    value.method !== 'tools/call'
  ) {
    return false;
  }

  if (value.method === 'tools/list') {
    return (
      value.params === undefined ||
      isRecord(value.params)
    );
  }

  if (!isRecord(value.params)) return false;

  if (
    typeof value.params.name !== 'string' ||
    value.params.name.trim().length === 0
  ) {
    return false;
  }

  if (value.params.arguments !== undefined) {
    if (!isRecord(value.params.arguments)) {
      return false;
    }
  }

  return true;
}

export class ToolCallFirewallApp {
  private _db?: FirewallStore;

  get db(): FirewallStore {
    if (!this._db) {
      if (process.env.NODE_ENV === 'production') {
        throw new Error('Database store not initialized');
      }

      this._db = new FirewallDatabase();
    }

    return this._db;
  }

  set db(store: FirewallStore) {
    this._db = store;
  }

  readonly capabilities = new CapabilityManager();

  readonly pdp = new PolicyDecisionPoint(
    this.capabilities
  );

  readonly pep: PolicyEnforcementPoint;
  readonly mcp: McpFirewallGateway;

  readonly auth: AuthService;

  readonly secrets = new SecretsManager();
  readonly governance = new GovernanceService();
  private readonly quotaService: ToolCallQuotaService;
  readonly incidents = new IncidentService();
  readonly webhooks = new WebhookService();

  readonly logger = new StructuredLogger();
  readonly metrics = new MetricsCollector();

  readonly agents = new Map<string, AgentContext>();
  readonly rules: PolicyRule[] = [];

  constructor(deps?: {
    db?: FirewallStore;
    auth?: AuthService;
    containerExecutor?: ContainerExecutor;
    quotaService?: ToolCallQuotaService;
  }) {
    if (deps?.db) {
      this._db = deps.db;
    }

    this.auth = deps?.auth ?? new AuthService();
    this.quotaService = deps?.quotaService ?? this.governance;

    this.pep = new PolicyEnforcementPoint(
      this.capabilities,
      deps?.containerExecutor
    );
    // Register the shared trusted container tools.
    for (const definition of TRUSTED_CONTAINER_TOOLS) {
      this.pep.registerContainerTool(
        definition.toolId,
        definition.config
      );
    }

    this.mcp = new McpFirewallGateway(
      this.pdp,
      this.pep
    );

    this.pep.registerTool(
      'echo',
      async (args) => ({ echoed: args })
    );
  }

  createHttpServer(): http.Server {
    return http.createServer(async (req, res) => {
      const correlationId =
        (req.headers['x-correlation-id'] as string) ??
        crypto.randomUUID();

      res.setHeader(
        'x-correlation-id',
        correlationId
      );

      res.setHeader(
        'content-type',
        'application/json'
      );

      const url = new URL(
        req.url ?? '/',
        'http://localhost'
      );

      const method = req.method ?? 'GET';

      try {
        if (
          method === 'GET' &&
          (
            url.pathname === '/' ||
            url.pathname === '/dashboard'
          )
        ) {
          const html = fs.readFileSync(
            path.join(
              process.cwd(),
              'frontend',
              'index.html'
            ),
            'utf8'
          );

          res.setHeader(
            'content-type',
            'text/html; charset=utf-8'
          );

          res.writeHead(200);
          res.end(html);
          return;
        }

        if (
          method === 'GET' &&
          url.pathname === '/health'
        ) {
          const dbOk = await this.db.healthCheck();

          res.writeHead(dbOk ? 200 : 503);

          res.end(
            JSON.stringify({
              status: dbOk ? 'ok' : 'degraded',
              database: dbOk ? 'connected' : 'error',
              metrics: this.metrics.snapshot(),
            })
          );

          return;
        }

        const body = await this.readJsonBody(req);

        if (
          method === 'POST' &&
          url.pathname === '/v1/auth/register'
        ) {
          const generatedTenantId =
            `org-${crypto.randomUUID().slice(0, 8)}`;

          const out = await this.auth.register(
            String(body.email),
            String(body.password),
            generatedTenantId,
            'owner'
          );

          res.writeHead(201);

          res.end(
            JSON.stringify({
              ...out,
              tenantId: generatedTenantId,
            })
          );

          return;
        }

        if (
          method === 'POST' &&
          url.pathname === '/v1/auth/login'
        ) {
          const out = await this.auth.login(
            String(body.email),
            String(body.password),
            req.socket.remoteAddress ?? '127.0.0.1',
            body.totpCode as string | undefined
          );

          res.writeHead(200);
          res.end(JSON.stringify(out));
          return;
        }

        // All other /v1/* routes require verified authentication.
        const principal = await this.authenticateRequest(req);

        if (!principal) {
          res.writeHead(401);

          res.end(
            JSON.stringify({
              error: 'Authentication required',
            })
          );

          return;
        }

        if (
          method === 'POST' &&
          url.pathname === '/v1/agents'
        ) {
          const agent = {
            agentId: String(
              body.agentId ?? crypto.randomUUID()
            ),

            tenantId: principal.tenantId,

            status: (
              body.status as
                | 'active'
                | 'suspended'
                | 'revoked'
            ) ?? 'active',

            allowedTools: Array.isArray(body.allowedTools)
              ? (body.allowedTools as string[])
              : ['echo'],

            policyVersion: Number(
              body.policyVersion ?? 1
            ),
          };

          await this.db.upsertAgent(agent);

          this.agents.set(
            agent.agentId,
            agent
          );

          res.writeHead(201);
          res.end(JSON.stringify(agent));
          return;
        }

        if (
          method === 'GET' &&
          url.pathname === '/v1/audit'
        ) {
          res.writeHead(200);

          res.end(
            JSON.stringify({
              logs: await this.db.listAuditLogs(
                principal.tenantId
              ),
            })
          );

          return;
        }

        if (
          method === 'GET' &&
          url.pathname === '/v1/policies'
        ) {
          res.writeHead(200);

          res.end(
            JSON.stringify({
              policies: await this.db.listPolicyRules(
                principal.tenantId
              ),
            })
          );

          return;
        }

        if (
          method === 'POST' &&
          url.pathname === '/v1/policies'
        ) {
          if (
            principal.role !== 'owner' &&
            principal.role !== 'admin'
          ) {
            res.writeHead(403);

            res.end(
              JSON.stringify({
                error:
                  'Insufficient permissions to manage policies',
              })
            );

            return;
          }

          const rule = {
            id: String(
              body.id ?? crypto.randomUUID()
            ),

            tenantId: principal.tenantId,

            name: String(
              body.name ?? 'Unnamed rule'
            ),

            effect: (
              body.effect as
                | 'ALLOW'
                | 'BLOCK'
                | 'REQUIRE_APPROVAL'
            ) ?? 'BLOCK',

            toolPattern: String(
              body.toolPattern ?? '*'
            ),

            riskScore: Number(
              body.riskScore ?? 50
            ),

            priority: Number(
              body.priority ?? 100
            ),

            enabled: body.enabled !== false,

            version: Number(
              body.version ?? 1
            ),
          };

          await this.db.upsertPolicyRule(rule);

          res.writeHead(201);
          res.end(JSON.stringify(rule));
          return;
        }

        if (
          method === 'POST' &&
          url.pathname === '/v1/firewall/evaluate'
        ) {
          this.metrics.inc('firewall.evaluate');

          const toolReq: ToolCallRequest = {
            ...(body as unknown as ToolCallRequest),
            tenantId: principal.tenantId,
            userId: principal.userId,
          };

          const agent =
            (await this.db.getAgent(
              toolReq.agentId,
              principal.tenantId
            )) ??
            this.agents.get(toolReq.agentId);

          if (
            !agent ||
            agent.tenantId !== principal.tenantId
          ) {
            res.writeHead(404);

            res.end(
              JSON.stringify({
                error: 'Agent not found',
              })
            );

            return;
          }

          const dbRules = await this.db.listPolicyRules(
            principal.tenantId
          );

          const decision = this.pdp.evaluate(
            toolReq,
            agent,
            [...dbRules, ...this.rules],
            true
          );

          const audit = this.governance.recordAudit({
            tenantId: principal.tenantId,
            correlationId,
            actorId: toolReq.agentId,
            action: 'firewall.evaluate',
            resource: toolReq.toolName,
            outcome: decision.effect,
            details: {
              decisionId: decision.decisionId,
              riskLevel: decision.riskLevel,
            },
          });

          await this.db.insertAuditLog(audit);

          res.writeHead(200);
          res.end(JSON.stringify(decision));
          return;
        }

        if (
          method === 'POST' &&
          url.pathname === '/v1/firewall/execute'
        ) {
          this.metrics.inc('firewall.execute');

          const {
            request: rawReq,
            capabilityToken,
          } = body as {
            request: ToolCallRequest;
            capabilityToken: string;
          };

          const toolReq: ToolCallRequest = {
            ...rawReq,
            tenantId: principal.tenantId,
            userId: principal.userId,
          };

          const quota = await this.quotaService.consumeToolCallQuota(
            principal.tenantId
          );

          if (!quota.allowed) {
            res.writeHead(429);

            res.end(
              JSON.stringify({
                error: 'Monthly tool-call quota exceeded',
                quota,
              })
            );

            return;
          }

          const record = await this.pep.execute(
            toolReq,
            capabilityToken,
            async () =>
              await this.db.getAgent(
                toolReq.agentId,
                principal.tenantId
              ),
            {
              allowedWorkspaceRoot: process.cwd(),
            }
          );

          res.writeHead(
            record.state === 'SUCCEEDED' ? 200 : 403
          );

          res.end(JSON.stringify(record));
          return;
        }

        if (
          method === 'POST' &&
          url.pathname === '/v1/approvals/resolve'
        ) {
          if (
            principal.role !== 'owner' &&
            principal.role !== 'admin'
          ) {
            res.writeHead(403);

            res.end(
              JSON.stringify({
                error:
                  'Insufficient permissions to resolve approvals',
              })
            );

            return;
          }

          const resolved = this.governance.resolveApproval(
            principal.tenantId,
            String(body.approvalId),
            body.decision as
              | 'APPROVED'
              | 'REJECTED',
            principal.userId
          );

          let capabilityToken: string | undefined;

          if (resolved.status === 'APPROVED') {
            const agent = await this.db.getAgent(
              resolved.agentId,
              principal.tenantId
            );

            if (!agent) {
              res.writeHead(404);

              res.end(
                JSON.stringify({
                  error:
                    'Approved agent not found for tenant',
                })
              );

              return;
            }

            capabilityToken = this.capabilities.issue({
              tenantId: resolved.tenantId,
              agentId: resolved.agentId,
              userId:
                resolved.reviewedBy ?? principal.userId,
              toolName: resolved.toolName,
              argsHash: resolved.argsHash,
              policyVersion: agent.policyVersion,
            });
          }

          res.writeHead(200);

          res.end(
            JSON.stringify({
              approval: resolved,
              capabilityToken,
            })
          );

          return;
        }

        if (
          method === 'POST' &&
          url.pathname === '/v1/mcp'
        ) {
          if (!isMcpJsonRpcRequest(body.rpc)) {
            res.writeHead(400);

            res.end(
              JSON.stringify({
                error: 'Invalid MCP JSON-RPC request',
              })
            );

            return;
          }

          if (
            typeof body.agentId !== 'string' ||
            !body.agentId.trim()
          ) {
            res.writeHead(400);

            res.end(
              JSON.stringify({
                error: 'Valid agentId is required',
              })
            );

            return;
          }

          const agentId = body.agentId;

          const agent = await this.db.getAgent(
            agentId,
            principal.tenantId
          );

          if (
            !agent ||
            agent.tenantId !== principal.tenantId
          ) {
            res.writeHead(404);

            res.end(
              JSON.stringify({
                error: 'Agent not found',
              })
            );

            return;
          }

          const rules = await this.db.listPolicyRules(
            principal.tenantId
          );

          const rpc = body.rpc;

          const out = await this.mcp.handleRequest(
            rpc,
            {
              tenantId: principal.tenantId,
              agent,
              userId: principal.userId,
              rules: [...rules, ...this.rules],
              allowedWorkspaceRoot: process.cwd(),
            }
          );

          res.writeHead(200);
          res.end(JSON.stringify(out));
          return;
        }

        res.writeHead(404);

        res.end(
          JSON.stringify({
            error: 'Not found',
          })
        );
      } catch (err) {
        this.logger.log('error', 'http.error', {
          correlationId,
          message: (err as Error).message,
        });

        res.writeHead(400);

        res.end(
          JSON.stringify({
            error: (err as Error).message,
          })
        );
      }
    });
  }

  private async authenticateRequest(
    req: http.IncomingMessage
  ): Promise<{
    userId: string;
    tenantId: string;
    role: string;
  } | null> {
    const authHeader = req.headers['authorization'];

    if (
      typeof authHeader === 'string' &&
      authHeader.startsWith('Bearer ')
    ) {
      return await this.auth.verifyAccessToken(
        authHeader.slice(7).trim()
      );
    }

    const apiKey = req.headers['x-api-key'];

    if (typeof apiKey === 'string') {
      const rec = await this.auth.verifyApiKey(
        apiKey.trim()
      );

      if (rec) {
        return {
          userId: rec.id,
          tenantId: rec.tenantId,
          role: 'service_account',
        };
      }
    }

    return null;
  }

  private readJsonBody(
    req: http.IncomingMessage
  ): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];

      req.on('data', (c) => chunks.push(c));

      req.on('end', () => {
        if (chunks.length === 0) {
          return resolve({});
        }

        try {
          resolve(
            JSON.parse(
              Buffer.concat(chunks).toString('utf8')
            ) as Record<string, unknown>
          );
        } catch {
          reject(new Error('Invalid JSON body'));
        }
      });

      req.on('error', reject);
    });
  }
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const port = Number(process.env.PORT ?? 8080);

  Promise.resolve()
    .then(() => {
      // Validate executor configuration before opening the database.
      const containerExecutor =
        createContainerExecutorFromEnvironment();

      return createFirewallStore().then((store) => ({
        store,
        containerExecutor,
      }));
    })
    .then(({ store, containerExecutor }) => {
      const auth =
        store instanceof PostgresFirewallRepository
          ? new AuthService(
              new PostgresAuthRepository(store.pool)
            )
          : new AuthService();

      const quotaService =
        store instanceof PostgresFirewallRepository
          ? new PostgresGovernanceQuotaService(store.pool)
          : undefined;

      const app = new ToolCallFirewallApp({
        db: store,
        auth,
        containerExecutor,
        quotaService,
      });

      const server = app.createHttpServer().listen(
        port,
        () => {
          app.logger.log(
            'info',
            'server.started',
            { port }
          );
        }
      );

      let shuttingDown = false;

      const shutdown = async () => {
        if (shuttingDown) return;
        shuttingDown = true;

        try {
          await new Promise<void>((resolve, reject) => {
            server.close((error) => {
              if (error) {
                reject(error);
              } else {
                resolve();
              }
            });
          });

          if (app.db.close) {
            await app.db.close();
          }

          process.exit(0);
        } catch (error) {
          process.stderr.write(
            JSON.stringify({
              level: 'error',
              event: 'server.shutdown_failed',
              message: (error as Error).message,
            }) + '\n'
          );

          process.exit(1);
        }
      };

      process.on('SIGTERM', shutdown);
      process.on('SIGINT', shutdown);
    })
    .catch((err) => {
      process.stderr.write(
        JSON.stringify({
          level: 'error',
          event: 'server.startup_failed',
          message: (err as Error).message,
        }) + '\n'
      );

      process.exit(1);
    });
}
