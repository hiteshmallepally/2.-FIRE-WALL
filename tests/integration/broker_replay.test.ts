import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  BrokerContainerExecutor,
} from '../../src/isolation/broker/broker_container_executor.ts';

import {
  signBrokerRequest,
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

  async execute(
    _config: ContainerToolConfig,
    _input: Record<string, unknown>,
    _toolId?: string
  ): Promise<ContainerExecutionResult> {
    this.calls += 1;

    return {
      stdout: 'replay-test-ok',
      stderr: '',
      exitCode: 0,
    };
  }
}

describe('Broker Replay Protection Integration', () => {
  it('rejects a second request with the same authenticated nonce', async () => {
    const registry = new BrokerToolRegistry();
    registry.register(TOOL_ID, CONFIG);

    const fakeExecutor = new FakeContainerExecutor();

    const executionService = new BrokerExecutionService(
      registry,
      fakeExecutor
    );

    const server = createBrokerHttpServer({
      secret: SECRET,
      replayStore: new (await import(
        '../../src/isolation/broker/auth.ts'
      )).InMemoryNonceReplayStore(),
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

      const body = JSON.stringify({
        version: 1,
        requestId: 'integration-replay-request-01',
        toolId: TOOL_ID,
        input: {
          message: 'test replay protection',
        },
      });

      const timestampMs = Date.now();
      const nonce = '0123456789abcdef0123456789abcdef';

      const auth = signBrokerRequest(
        SECRET,
        'POST',
        '/execute',
        body,
        timestampMs,
        nonce
      );

      const headers = {
        'content-type': 'application/json',
        'x-broker-timestamp': auth.timestamp,
        'x-broker-nonce': auth.nonce,
        'x-broker-signature': auth.signature,
      };

      const firstResponse = await fetch(
        `${baseUrl}/execute`,
        {
          method: 'POST',
          headers,
          body,
        }
      );

      assert.equal(firstResponse.status, 200);

      assert.ok(
        firstResponse.headers.get('x-broker-response-signature'),
        'First response should be authenticated'
      );

      const firstBody = await firstResponse.json() as {
        success: boolean;
        result?: {
          stdout: string;
        };
      };

      assert.equal(firstBody.success, true);
      assert.equal(firstBody.result?.stdout, 'replay-test-ok');

      const secondResponse = await fetch(
        `${baseUrl}/execute`,
        {
          method: 'POST',
          headers,
          body,
        }
      );

      assert.equal(secondResponse.status, 401);

      assert.equal(
        secondResponse.headers.get('x-broker-response-signature'),
        null,
        'Unauthenticated replay rejection must not be signed'
      );

      const secondBody = await secondResponse.json() as {
        success: boolean;
        error: string;
      };

      assert.equal(secondBody.success, false);
      assert.equal(secondBody.error, 'REPLAYED_REQUEST');

      assert.equal(
        fakeExecutor.calls,
        1,
        'Replayed request must never execute twice'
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