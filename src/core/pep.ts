
import crypto from 'node:crypto';

import type {
  ExecutionRecord,
  ToolCallRequest,
} from './types.ts';

import type { AgentContext } from './pdp.ts';

import { CapabilityManager } from './capability.ts';
import { transitionExecution } from './state-machine.ts';

import {
  hashNormalizedArgs,
  validateExecutionPath,
  validateNetworkDestination,
} from './toctou.ts';

import { DockerContainerExecutor } from '../isolation/container_executor.ts';

import type {
  ContainerExecutor,
  ContainerToolConfig,
} from '../isolation/types.ts';

export type ToolHandler = (
  args: Record<string, unknown>
) => Promise<unknown>;

export interface PepExecutionOptions {
  allowedWorkspaceRoot?: string;
}

export class PolicyEnforcementPoint {
  private readonly capabilities: CapabilityManager;

  private readonly handlers = new Map<string, ToolHandler>();

  private readonly containerTools =
    new Map<string, ContainerToolConfig>();

  private readonly containerExecutor: ContainerExecutor;

  private readonly executions = new Map<string, ExecutionRecord>();

  private readonly idempotencyIndex = new Map<string, string>();

  constructor(
    capabilities: CapabilityManager,
    containerExecutor: ContainerExecutor = new DockerContainerExecutor()
  ) {
    this.capabilities = capabilities;
    this.containerExecutor = containerExecutor;
  }

  // Register a trusted in-process tool.
  registerTool(
    toolName: string,
    handler: ToolHandler
  ): void {
    this.validateToolName(toolName);

    if (typeof handler !== 'function') {
      throw new Error('Tool handler must be a function');
    }

    if (
      this.handlers.has(toolName) ||
      this.containerTools.has(toolName)
    ) {
      throw new Error(`Tool '${toolName}' is already registered`);
    }

    this.handlers.set(toolName, handler);
  }

  // Register an isolated container-backed tool.
  registerContainerTool(
    toolName: string,
    config: ContainerToolConfig
  ): void {
    this.validateToolName(toolName);

    if (
      this.handlers.has(toolName) ||
      this.containerTools.has(toolName)
    ) {
      throw new Error(`Tool '${toolName}' is already registered`);
    }

    if (!config || typeof config !== 'object') {
      throw new Error('Container configuration is required');
    }

    // Copy and freeze trusted registration metadata.
    // Agent arguments cannot override these settings.
    const trustedConfig: ContainerToolConfig = Object.freeze({
      ...config,
    });

    this.containerTools.set(toolName, trustedConfig);
  }

  private validateToolName(toolName: string): void {
    if (
      typeof toolName !== 'string' ||
      toolName.trim().length === 0
    ) {
      throw new Error('Tool name must be a non-empty string');
    }
  }

  // Return all registered tools for MCP discovery.
  getRegisteredToolNames(): string[] {
    return [
      ...this.handlers.keys(),
      ...this.containerTools.keys(),
    ].sort();
  }

  getExecution(
    executionId: string
  ): ExecutionRecord | undefined {
    return this.executions.get(executionId);
  }

  async execute(
    request: ToolCallRequest,
    capabilityToken: string,
    getLiveAgent: () =>
      | AgentContext
      | undefined
      | Promise<AgentContext | undefined>,
    options: PepExecutionOptions = {}
  ): Promise<ExecutionRecord> {

    const argsHash = hashNormalizedArgs(request.arguments);

    // 1. Check idempotency.
    if (request.idempotencyKey) {
      const indexKey =
        `${request.tenantId}:${request.idempotencyKey}`;

      const existingId = this.idempotencyIndex.get(indexKey);

      if (existingId) {
        const existing = this.executions.get(existingId);

        if (existing) {
          const sameRequest =
            existing.tenantId === request.tenantId &&
            existing.agentId === request.agentId &&
            existing.userId === request.userId &&
            existing.toolName === request.toolName &&
            existing.argsHash === argsHash;

          if (!sameRequest) {
            throw new Error(
              'Idempotency key reused with different execution request'
            );
          }

          return existing;
        }
      }
    }

    // 2. Create execution record.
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
      history: [
        {
          from: null,
          to: 'CREATED',
          at: now,
        },
      ],
      createdAt: now,
      updatedAt: now,
    };

    this.executions.set(record.executionId, record);

    if (request.idempotencyKey) {
      this.idempotencyIndex.set(
        `${request.tenantId}:${request.idempotencyKey}`,
        record.executionId
      );
    }

    transitionExecution(
      record,
      'VALIDATING',
      'Verifying capability and TOCTOU invariants'
    );

    // 3. Revalidate live agent.
    const liveAgent = await getLiveAgent();

    if (
      !liveAgent ||
      liveAgent.tenantId !== request.tenantId ||
      liveAgent.agentId !== request.agentId ||
      liveAgent.status !== 'active'
    ) {
      return transitionExecution(
        record,
        'BLOCKED',
        'Agent missing, cross-tenant, or inactive at execution time'
      );
    }

    // 4. Verify and consume capability.
    const capCheck = this.capabilities.verifyAndConsume(
      capabilityToken,
      {
        tenantId: request.tenantId,
        agentId: request.agentId,
        userId: request.userId,
        toolName: request.toolName,
        argsHash,
        policyVersion: liveAgent.policyVersion,
      }
    );

    if (!capCheck.valid) {
      return transitionExecution(
        record,
        'BLOCKED',
        capCheck.reason
      );
    }

    // 5. Validate filesystem paths.
    if (
      typeof request.arguments.path === 'string' &&
      options.allowedWorkspaceRoot
    ) {
      const pathCheck = validateExecutionPath(
        request.arguments.path,
        options.allowedWorkspaceRoot
      );

      if (!pathCheck.safe) {
        return transitionExecution(
          record,
          'BLOCKED',
          pathCheck.reason
        );
      }
    }

    // 6. Validate network destinations.
    if (typeof request.arguments.url === 'string') {
      const netCheck = await validateNetworkDestination(
        request.arguments.url
      );

      if (!netCheck.safe) {
        return transitionExecution(
          record,
          'BLOCKED',
          netCheck.reason
        );
      }
    }

    // 7. Resolve trusted tool registration.
    const handler = this.handlers.get(request.toolName);

    const containerConfig =
      this.containerTools.get(request.toolName);

    if (!handler && !containerConfig) {
      record.error =
        `Tool '${request.toolName}' is not registered`;

      return transitionExecution(
        record,
        'FAILED',
        record.error
      );
    }

    transitionExecution(
      record,
      'AUTHORIZED',
      'Capability verified and TOCTOU checks passed'
    );

    // 8. Execute through the explicitly registered backend.
    transitionExecution(
      record,
      'RUNNING',
      handler
        ? 'Executing trusted in-process tool handler'
        : 'Executing isolated container tool'
    );

    try {
      if (handler) {
        record.result = await handler(request.arguments);
      } else if (containerConfig) {

        // No in-process fallback is permitted.
        const result = await this.containerExecutor.execute(
          containerConfig,
          request.arguments,
          request.toolName
        );
        // A non-zero container exit is a failed execution.
        if (result.exitCode !== 0) {
          record.error =
            `Container exited with code ${result.exitCode}: ` +
            result.stderr.slice(0, 2000);

          return transitionExecution(
            record,
            'FAILED',
            record.error
          );
        }

        record.result = result;
      } else {
        // Defensive fail-closed branch.
        throw new Error(
          'No valid execution backend registered'
        );
      }

      return transitionExecution(
        record,
        'SUCCEEDED',
        'Tool execution completed'
      );

    } catch (err) {
      record.error =
        err instanceof Error
          ? err.message
          : String(err);

      return transitionExecution(
        record,
        'FAILED',
        record.error
      );
    }
  }
}
