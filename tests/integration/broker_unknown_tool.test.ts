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

  async execute(
    _config: ContainerToolConfig,
    _input: Record<string, unknown>,
    _toolId?: string
  ): Promise<ContainerExecutionResult> {
    this.calls += 1;

    return {
      stdout: 'unexpected execution',
      stderr: '',
      exitCode: 0,
    };
  }
}

describe('Broker Unknown Tool Integration', () => {
  it('returns an authenticated TOOL_NOT_FOUND response without execution', async () => {
    const registry = new BrokerToolRegistry();
    const fakeExecutor = new FakeContainerExecutor();

    const executionService = new BrokerExecutionService(
      registry,
      fakeExecutor
    );

    const server = createBrokerHttpServer({
      secret: SECRET,
      replayStore: new InMemoryNonceReplayStore(),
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

      const client = new BrokerContainerExecutor({
        baseUrl: `http://127.0.0.1:${address.port}`,
        secret: SECRET,
        timeoutMs: 5000,
      });

      await assert.rejects(
        client.execute(
          CONFIG,
          { message: 'this tool does not exist' },
          'integration.missing-tool'
        ),
        /Broker execution failed: TOOL_NOT_FOUND/
      );

      assert.equal(
        fakeExecutor.calls,
        0,
        'Unknown tools must never reach the container executor'
      );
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