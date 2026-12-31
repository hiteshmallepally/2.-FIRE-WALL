
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { CapabilityManager } from '../../src/core/capability.ts';

import {
  PolicyDecisionPoint,
  type AgentContext,
} from '../../src/core/pdp.ts';

import { PolicyEnforcementPoint } from '../../src/core/pep.ts';

import type {
  ContainerExecutor,
  ContainerExecutionResult,
  ContainerToolConfig,
} from '../../src/isolation/types.ts';

import type { ToolCallRequest } from '../../src/core/types.ts';

class FakeContainerExecutor implements ContainerExecutor {
  calls = 0;

  receivedConfig?: ContainerToolConfig;
  receivedInput?: Record<string, unknown>;
  receivedToolId?: string;

  private readonly result: ContainerExecutionResult;
  private readonly shouldFail: boolean;

  constructor(
    result: ContainerExecutionResult = {
      stdout: '{"message":"success"}',
      stderr: '',
      exitCode: 0,
    },
    shouldFail = false
  ) {
    this.result = result;
    this.shouldFail = shouldFail;
  }

  async execute(
    config: ContainerToolConfig,
    input: Record<string, unknown>,
    toolId?: string
  ): Promise<ContainerExecutionResult> {
    this.calls++;

    this.receivedConfig = config;
    this.receivedInput = input;
    this.receivedToolId = toolId;

    if (this.shouldFail) {
      throw new Error('Docker runtime unavailable');
    }

    return this.result;
  }
}

const config: ContainerToolConfig = {
  image: 'example/tool@sha256:' + 'a'.repeat(64),
  expectedDigest: 'sha256:' + 'a'.repeat(64),
  timeoutMs: 5000,
  maxInputBytes: 4096,
  maxOutputBytes: 8192,
  cpus: 0.5,
  memoryLimitMb: 128,
  pidsLimit: 32,
};

function createExecutionContext() {
  const capabilities = new CapabilityManager(
    'pep-container-test-secret'
  );

  const pdp = new PolicyDecisionPoint(capabilities);

  const agent: AgentContext = {
    agentId: 'container-agent',
    tenantId: 'container-tenant',
    status: 'active',
    allowedTools: ['container.echo'],
    policyVersion: 1,
  };

  const request: ToolCallRequest = {
    requestId: 'container-request-1',
    tenantId: 'container-tenant',
    agentId: 'container-agent',
    userId: 'container-user',
    toolName: 'container.echo',
    arguments: { message: 'hello' },
    policyVersion: 1,
    correlationId: 'container-correlation-1',
    timestamp: new Date().toISOString(),
  };

  return {
    capabilities,
    pdp,
    agent,
    request,
  };
}

describe('PEP Container Execution', () => {
  it('executes a registered container tool after authorization', async () => {
    const context = createExecutionContext();
    const executor = new FakeContainerExecutor();

    const pep = new PolicyEnforcementPoint(
      context.capabilities,
      executor
    );

    pep.registerContainerTool('container.echo', config);

    const decision = context.pdp.evaluate(
      context.request,
      context.agent,
      []
    );

    assert.equal(decision.effect, 'ALLOW');
    assert.ok(decision.capabilityToken);

    const execution = await pep.execute(
      context.request,
      decision.capabilityToken!,
      () => context.agent
    );

    assert.equal(execution.state, 'SUCCEEDED');
    assert.equal(executor.calls, 1);

    assert.deepEqual(executor.receivedInput, {
      message: 'hello',
    });

    assert.equal(
      executor.receivedToolId,
      'container.echo'
    );

    assert.deepEqual(execution.result, {
      stdout: '{"message":"success"}',
      stderr: '',
      exitCode: 0,
    });
  });

  it('fails execution when the container exits with a non-zero code', async () => {
    const context = createExecutionContext();

    const executor = new FakeContainerExecutor({
      stdout: '',
      stderr: 'Tool execution failed',
      exitCode: 1,
    });

    const pep = new PolicyEnforcementPoint(
      context.capabilities,
      executor
    );

    pep.registerContainerTool('container.echo', config);

    const decision = context.pdp.evaluate(
      context.request,
      context.agent,
      []
    );

    assert.ok(decision.capabilityToken);

    const execution = await pep.execute(
      context.request,
      decision.capabilityToken!,
      () => context.agent
    );

    assert.equal(execution.state, 'FAILED');
    assert.match(
      execution.error ?? '',
      /exited with code 1/
    );

    assert.equal(executor.calls, 1);
    assert.equal(
      executor.receivedToolId,
      'container.echo'
    );
  });

  it('fails closed when the isolated runtime is unavailable', async () => {
    const context = createExecutionContext();

    const executor = new FakeContainerExecutor(
      undefined,
      true
    );

    const pep = new PolicyEnforcementPoint(
      context.capabilities,
      executor
    );

    pep.registerContainerTool('container.echo', config);

    const decision = context.pdp.evaluate(
      context.request,
      context.agent,
      []
    );

    assert.ok(decision.capabilityToken);

    const execution = await pep.execute(
      context.request,
      decision.capabilityToken!,
      () => context.agent
    );

    assert.equal(execution.state, 'FAILED');

    assert.match(
      execution.error ?? '',
      /Docker runtime unavailable/
    );

    assert.equal(executor.calls, 1);
  });

  it('blocks container execution when capability is invalid', async () => {
    const context = createExecutionContext();
    const executor = new FakeContainerExecutor();

    const pep = new PolicyEnforcementPoint(
      context.capabilities,
      executor
    );

    pep.registerContainerTool('container.echo', config);

    const execution = await pep.execute(
      context.request,
      'invalid-capability-token',
      () => context.agent
    );

    assert.equal(execution.state, 'BLOCKED');

    // Invalid capability must never reach the executor.
    assert.equal(executor.calls, 0);
    assert.equal(executor.receivedToolId, undefined);
  });

  it('rejects duplicate registration across execution types', () => {
    const context = createExecutionContext();

    const pep = new PolicyEnforcementPoint(
      context.capabilities
    );

    pep.registerTool(
      'container.echo',
      async () => 'trusted'
    );

    assert.throws(
      () => pep.registerContainerTool(
        'container.echo',
        config
      ),
      /already registered/
    );

    const secondPep = new PolicyEnforcementPoint(
      context.capabilities
    );

    secondPep.registerContainerTool(
      'container.echo',
      config
    );

    assert.throws(
      () => secondPep.registerTool(
        'container.echo',
        async () => 'trusted'
      ),
      /already registered/
    );
  });

  it('preserves registered configuration when the original object changes', async () => {
    const context = createExecutionContext();
    const executor = new FakeContainerExecutor();

    const pep = new PolicyEnforcementPoint(
      context.capabilities,
      executor
    );

    const originalConfig = { ...config };

    pep.registerContainerTool(
      'container.echo',
      originalConfig
    );

    originalConfig.image = 'attacker/modified-image';

    const decision = context.pdp.evaluate(
      context.request,
      context.agent,
      []
    );

    assert.ok(decision.capabilityToken);

    const execution = await pep.execute(
      context.request,
      decision.capabilityToken!,
      () => context.agent
    );

    assert.equal(execution.state, 'SUCCEEDED');

    assert.equal(
      executor.receivedConfig?.image,
      config.image
    );

    assert.equal(
      executor.receivedToolId,
      'container.echo'
    );
  });
});
