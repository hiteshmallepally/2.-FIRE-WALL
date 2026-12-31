
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  BrokerExecutionService,
} from '../../../../src/isolation/broker/execution_service.ts';

import {
  BrokerToolRegistry,
} from '../../../../src/isolation/broker/registry.ts';

import {
  BROKER_PROTOCOL_VERSION,
  BrokerProtocolError,
} from '../../../../src/isolation/broker/protocol.ts';

import type {
  ContainerExecutor,
  ContainerExecutionResult,
  ContainerToolConfig,
} from '../../../../src/isolation/types.ts';

const DIGEST = `sha256:${'a'.repeat(64)}`;

const CONFIG: ContainerToolConfig = {
  image: `example/parser@${DIGEST}`,
  expectedDigest: DIGEST,
  timeoutMs: 5000,
  maxInputBytes: 1024,
  maxOutputBytes: 4096,
  cpus: 0.5,
  memoryLimitMb: 256,
  pidsLimit: 32,
};

const REQUEST = {
  version: BROKER_PROTOCOL_VERSION,
  requestId: 'request-123',
  toolId: 'document.parser',
  input: {
    filename: 'sample.pdf',
  },
};

class FakeExecutor implements ContainerExecutor {
  public calls = 0;
  public receivedConfig?: ContainerToolConfig;
  public receivedInput?: Record<string, unknown>;
  public receivedToolId?: string;

  public result: ContainerExecutionResult = {
    stdout: 'parsed',
    stderr: '',
    exitCode: 0,
  };

  public shouldFail = false;

  async execute(
    config: ContainerToolConfig,
    input: Record<string, unknown>,
    toolId?: string
  ): Promise<ContainerExecutionResult> {
    this.calls += 1;
    this.receivedConfig = config;
    this.receivedInput = input;
    this.receivedToolId = toolId;

    if (this.shouldFail) {
      throw new Error('Internal Docker daemon failure');
    }

    return this.result;
  }
}

function createService(executor: FakeExecutor) {
  const registry = new BrokerToolRegistry();

  registry.register('document.parser', CONFIG);

  return new BrokerExecutionService(registry, executor);
}

describe('Broker Execution Service', () => {
  it('executes a registered tool using broker-owned configuration', async () => {
    const executor = new FakeExecutor();
    const service = createService(executor);

    const response = await service.execute(REQUEST);

    assert.equal(response.success, true);
    assert.equal(response.requestId, 'request-123');
    assert.deepEqual(response.result, {
      stdout: 'parsed',
      stderr: '',
      exitCode: 0,
    });

    assert.equal(executor.calls, 1);
    assert.equal(
      executor.receivedConfig?.image,
      CONFIG.image
    );
    assert.deepEqual(executor.receivedInput, REQUEST.input);
    assert.equal(executor.receivedToolId, REQUEST.toolId);
  });

  it('rejects malformed requests before execution', async () => {
    const executor = new FakeExecutor();
    const service = createService(executor);

    await assert.rejects(
      () => service.execute({
        ...REQUEST,
        dockerCommand: 'untrusted-command',
      }),
      BrokerProtocolError
    );

    assert.equal(executor.calls, 0);
  });

  it('does not execute unregistered tools', async () => {
    const executor = new FakeExecutor();
    const service = createService(executor);

    const response = await service.execute({
      ...REQUEST,
      toolId: 'unknown.tool',
    });

    assert.equal(response.success, false);
    assert.equal(response.error?.code, 'TOOL_NOT_FOUND');
    assert.equal(executor.calls, 0);
  });

  it('enforces the registered tool input limit', async () => {
    const executor = new FakeExecutor();
    const service = createService(executor);

    const response = await service.execute({
      ...REQUEST,
      input: {
        data: 'x'.repeat(CONFIG.maxInputBytes),
      },
    });

    assert.equal(response.success, false);
    assert.equal(response.error?.code, 'INPUT_TOO_LARGE');
    assert.equal(executor.calls, 0);
  });

  it('does not expose internal executor exceptions', async () => {
    const executor = new FakeExecutor();
    executor.shouldFail = true;

    const service = createService(executor);

    const response = await service.execute(REQUEST);

    assert.equal(response.success, false);
    assert.equal(response.error?.code, 'EXECUTION_FAILED');
    assert.equal(
      response.error?.message,
      'Isolated tool execution failed'
    );

    assert.equal(
      response.error?.message.includes('Docker daemon'),
      false
    );
  });

  it('preserves non-zero tool exit codes in execution results', async () => {
    const executor = new FakeExecutor();

    executor.result = {
      stdout: '',
      stderr: 'parser failed',
      exitCode: 2,
    };

    const service = createService(executor);

    const response = await service.execute(REQUEST);

    assert.equal(response.success, true);
    assert.equal(response.result?.exitCode, 2);
    assert.equal(response.result?.stderr, 'parser failed');
  });

  it('preserves the original request ID in every response', async () => {
    const executor = new FakeExecutor();
    const service = createService(executor);

    const response = await service.execute({
      ...REQUEST,
      requestId: 'another-request-456',
    });

    assert.equal(response.requestId, 'another-request-456');
  });
});
