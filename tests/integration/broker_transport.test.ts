import http from 'node:http';
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  BrokerContainerExecutor,
} from '../../src/isolation/broker/broker_container_executor.ts';

import {
  InMemoryNonceReplayStore,
} from '../../src/isolation/broker/auth.ts';

import {
  BrokerExecutionService,
} from '../../src/isolation/broker/execution_service.ts';

import {
  BrokerToolRegistry,
} from '../../src/isolation/broker/registry.ts';

import {
  createBrokerHttpServer,
} from '../../src/isolation/broker/http_server.ts';

import type {
  ContainerExecutor,
  ContainerExecutionResult,
  ContainerToolConfig,
} from '../../src/isolation/types.ts';

const SECRET = 'integration-test-broker-secret-32-bytes-minimum';

const TOOL_ID = 'integration.echo';

const DIGEST = `sha256:${'a'.repeat(64)}`;

const CONFIG: ContainerToolConfig = {
  image: `example/integration-tool@${DIGEST}`,
  expectedDigest: DIGEST,
  timeoutMs: 5000,
  maxInputBytes: 64 * 1024,
  maxOutputBytes: 64 * 1024,
  cpus: 0.5,
  memoryLimitMb: 256,
  pidsLimit: 32,
};

class FakeContainerExecutor implements ContainerExecutor {
  public calls = 0;
  public receivedToolId?: string;
  public receivedInput?: Record<string, unknown>;

  async execute(
    _config: ContainerToolConfig,
    input: Record<string, unknown>,
    toolId?: string
  ): Promise<ContainerExecutionResult> {
    this.calls += 1;
    this.receivedToolId = toolId;
    this.receivedInput = input;

    return {
      stdout: JSON.stringify({
        echoed: input,
        toolId,
      }),
      stderr: '',
      exitCode: 0,
    };
  }
}

describe('Broker HTTP Transport Integration', () => {
  it('authenticates, executes, and verifies a complete broker request', async () => {
    const registry = new BrokerToolRegistry();

    registry.register(TOOL_ID, CONFIG);

    const fakeExecutor = new FakeContainerExecutor();

    const executionService = new BrokerExecutionService(
      registry,
      fakeExecutor
    );

    const replayStore = new InMemoryNonceReplayStore();

    const server = createBrokerHttpServer({
      secret: SECRET,
      replayStore,
      executionService,
    });

    try {
      await new Promise<void>((resolve, reject) => {
        server.once('error', reject);

        server.listen(0, '127.0.0.1', () => {
          server.removeListener('error', reject);
          resolve();
        });
      });

      const address = server.address();

      if (address === null || typeof address === 'string') {
        throw new Error('Expected a TCP server address');
      }

      const baseUrl = `http://127.0.0.1:${address.port}`;

      const brokerClient = new BrokerContainerExecutor({
        baseUrl,
        secret: SECRET,
        timeoutMs: 5000,
      });

      const input = {
        message: 'hello from integration test',
        requestNumber: 42,
      };

      const result = await brokerClient.execute(
        CONFIG,
        input,
        TOOL_ID
      );

      assert.equal(result.stderr, '');
      assert.equal(result.exitCode, 0);

      assert.deepEqual(
        JSON.parse(result.stdout),
        {
          echoed: input,
          toolId: TOOL_ID,
        }
      );

      assert.equal(fakeExecutor.calls, 1);
      assert.equal(fakeExecutor.receivedToolId, TOOL_ID);
      assert.deepEqual(fakeExecutor.receivedInput, input);
    } finally {
      if (server.listening) {
        await new Promise<void>((resolve, reject) => {
          server.close((error) => {
            if (error) reject(error);
            else resolve();
          });
        });
      }
    }
  });
});