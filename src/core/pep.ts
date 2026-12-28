import crypto from 'node:crypto';
import type { ExecutionRecord, ToolCallRequest } from './types.ts';
import type { AgentContext } from './pdp.ts';
import { CapabilityManager } from './capability.ts';
import { transitionExecution } from './state-machine.ts';
import { hashNormalizedArgs, validateExecutionPath, validateNetworkDestination } from './toctou.ts';

export type ToolHandler = (args: Record<string, unknown>) => Promise<unknown>;

export interface PepExecutionOptions {
  allowedWorkspaceRoot?: string;
}

export class PolicyEnforcementPoint {
  private readonly capabilities: CapabilityManager;
  private readonly handlers = new Map<string, ToolHandler>();
  private readonly executions = new Map<string, ExecutionRecord>();
  private readonly idempotencyIndex = new Map<string, string>();

  constructor(capabilities: CapabilityManager) {
    this.capabilities = capabilities;
  }

  registerTool(toolName: string, handler: ToolHandler): void {
    this.handlers.set(toolName, handler);
  }

  getExecution(executionId: string): ExecutionRecord | undefined {
    return this.executions.get(executionId);
  }

  async execute(
    request: ToolCallRequest,
    capabilityToken: string,
    getLiveAgent: () => AgentContext | undefined,
    options: PepExecutionOptions = {}
  ): Promise<ExecutionRecord> {
    if (request.idempotencyKey) {
      const existingId = this.idempotencyIndex.get(`${request.tenantId}:${request.idempotencyKey}`);
      if (existingId) {
        const existing = this.executions.get(existingId);
        if (existing) return existing;
      }
    }

    const argsHash = hashNormalizedArgs(request.arguments);
    const now = new Date().toISOString();
    const record: ExecutionRecord = {
      executionId: crypto.randomUUID(),
      requestId: request.requestId,
      idempotencyKey: request.idempotencyKey,
      tenantId: request.tenantId,
      agentId: request.agentId,
      userId: request.userId,
      toolName: request.toolName,
      argsHash,
      state: 'CREATED',
      history: [{ from: null, to: 'CREATED', at: now }],
      createdAt: now,
      updatedAt: now,
    };

    this.executions.set(record.executionId, record);
    if (request.idempotencyKey) {
      this.idempotencyIndex.set(`${request.tenantId}:${request.idempotencyKey}`, record.executionId);
    }

    transitionExecution(record, 'VALIDATING', 'Verifying capability and TOCTOU invariants');

    // 1. Revalidate live agent status and policy version at execution time
    const liveAgent = getLiveAgent();
    if (!liveAgent || liveAgent.tenantId !== request.tenantId || liveAgent.status !== 'active') {
      return transitionExecution(record, 'BLOCKED', 'Agent missing, cross-tenant, or inactive at execution time');
    }

    // 2. Verify & consume capability token (prevents replay, expiry, tampering)
    const capCheck = this.capabilities.verifyAndConsume(capabilityToken, {
      tenantId: request.tenantId,
      agentId: request.agentId,
      userId: request.userId,
      toolName: request.toolName,
      argsHash,
      policyVersion: liveAgent.policyVersion,
    });

    if (!capCheck.valid) {
      return transitionExecution(record, 'BLOCKED', capCheck.reason);
    }

    // 3. TOCTOU checks on filesystem paths and network destinations
    if (typeof request.arguments.path === 'string' && options.allowedWorkspaceRoot) {
      const pathCheck = validateExecutionPath(request.arguments.path, options.allowedWorkspaceRoot);
      if (!pathCheck.safe) {
        return transitionExecution(record, 'BLOCKED', pathCheck.reason);
      }
    }

    if (typeof request.arguments.url === 'string') {
      const netCheck = await validateNetworkDestination(request.arguments.url);
      if (!netCheck.safe) {
        return transitionExecution(record, 'BLOCKED', netCheck.reason);
      }
    }

    transitionExecution(record, 'AUTHORIZED', 'Capability verified and TOCTOU checks passed');

    const handler = this.handlers.get(request.toolName);
    if (!handler) {
      record.error = `Tool '${request.toolName}' is not registered`;
      return transitionExecution(record, 'FAILED', record.error);
    }

    transitionExecution(record, 'RUNNING', 'Executing tool handler');
    try {
      record.result = await handler(request.arguments);
      return transitionExecution(record, 'SUCCEEDED', 'Tool execution completed');
    } catch (err) {
      record.error = (err as Error).message;
      return transitionExecution(record, 'FAILED', record.error);
    }
  }
}
