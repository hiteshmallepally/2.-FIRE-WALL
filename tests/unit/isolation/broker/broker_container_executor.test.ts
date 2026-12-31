
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  BrokerContainerExecutor,
} from '../../../../src/isolation/broker/broker_container_executor.ts';

import {
  InMemoryNonceReplayStore,
  signBrokerResponse,
  verifyBrokerRequest,
} from '../../../../src/isolation/broker/auth.ts';

import type {
  BrokerExecutionRequest,
  BrokerExecutionResponse,
} from '../../../../src/isolation/broker/protocol.ts';

const SECRET =
  'test-broker-secret-with-at-least-32-bytes';

const CONFIG = {
  image: 'test/image@sha256:' + 'a'.repeat(64),
  expectedDigest: 'sha256:' + 'a'.repeat(64),
  timeoutMs: 10_000,
  maxInputBytes: 64 * 1024,
  maxOutputBytes: 64 * 1024,
  cpus: 1,
  memoryLimitMb: 128,
  pidsLimit: 32,
};

function createSignedResponse(
  status: number,
  body: string,
  timestamp: string,
  nonce: string
): Response {
  const signature = signBrokerResponse(
    SECRET,
    'POST',
    '/execute',
    status,
    { timestamp, nonce },
    body
  );

  return new Response(body, {
    status,
    headers: {
      'content-type': 'application/json',
      'x-broker-response-signature': signature,
    },
  });
}

describe('BrokerContainerExecutor', () => {
  it('sends an authenticated request and accepts a valid response', async () => {
    let receivedRequest: BrokerExecutionRequest | undefined;

    const executor = new BrokerContainerExecutor({
      baseUrl: 'http://localhost:8080',
      secret: SECRET,

      fetchImpl: async (_url, init) => {
        assert.equal(init?.method, 'POST');

        const headers = new Headers(init?.headers);
        const body = String(init?.body);

        const timestamp = headers.get('x-broker-timestamp');
        const nonce = headers.get('x-broker-nonce');
        const signature = headers.get('x-broker-signature');

        assert.ok(timestamp);
        assert.ok(nonce);
        assert.ok(signature);

        await verifyBrokerRequest(
          SECRET,
          {
            method: 'POST',
            path: '/execute',
            body,
            headers: {
              timestamp,
              nonce,
              signature,
            },
          },
          new InMemoryNonceReplayStore()
        );

        receivedRequest = JSON.parse(body) as BrokerExecutionRequest;

        const response: BrokerExecutionResponse = {
          version: 1,
          requestId: receivedRequest.requestId,
          success: true,
          result: {
            stdout: 'hello',
            stderr: '',
            exitCode: 0,
          },
        };

        const responseBody = JSON.stringify(response);

        return createSignedResponse(
          200,
          responseBody,
          timestamp,
          nonce
        );
      },
    });

    const result = await executor.execute(
      CONFIG,
      { message: 'hello' },
      'echo'
    );

    assert.equal(result.stdout, 'hello');
    assert.equal(result.stderr, '');
    assert.equal(result.exitCode, 0);

    assert.equal(receivedRequest?.toolId, 'echo');
    assert.deepEqual(receivedRequest?.input, {
      message: 'hello',
    });
  });

  it('rejects execution when tool ID is missing', async () => {
    const executor = new BrokerContainerExecutor({
      baseUrl: 'http://localhost:8080',
      secret: SECRET,
      fetchImpl: async () => {
        throw new Error('Fetch must not be called');
      },
    });

    await assert.rejects(
      executor.execute(CONFIG, {}),
      /Broker tool ID is required/
    );
  });

  it('rejects an unsigned response', async () => {
    const executor = new BrokerContainerExecutor({
      baseUrl: 'http://localhost:8080',
      secret: SECRET,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({ success: true }),
          { status: 200 }
        ),
    });

    await assert.rejects(
      executor.execute(CONFIG, {}, 'echo'),
      /not authenticated/
    );
  });

  it('rejects a response whose body was tampered with', async () => {
    const executor = new BrokerContainerExecutor({
      baseUrl: 'http://localhost:8080',
      secret: SECRET,

      fetchImpl: async (_url, init) => {
        const headers = new Headers(init?.headers);

        const timestamp =
          headers.get('x-broker-timestamp')!;

        const nonce =
          headers.get('x-broker-nonce')!;

        const originalBody = JSON.stringify({
          version: 1,
          requestId: 'test-request',
          success: true,
          result: {
            stdout: 'original',
            stderr: '',
            exitCode: 0,
          },
        });

        const signedResponse = createSignedResponse(
          200,
          originalBody,
          timestamp,
          nonce
        );

        const signature = signedResponse.headers.get(
          'x-broker-response-signature'
        );

        return new Response(
          originalBody.replace('original', 'tampered'),
          {
            status: 200,
            headers: {
              'x-broker-response-signature': signature!,
            },
          }
        );
      },
    });

    await assert.rejects(
      executor.execute(CONFIG, {}, 'echo'),
      /authentication failed/
    );
  });

  it('accepts an authenticated HTTP error envelope but rejects execution', async () => {
    const executor = new BrokerContainerExecutor({
      baseUrl: 'http://localhost:8080',
      secret: SECRET,

      fetchImpl: async (_url, init) => {
        const headers = new Headers(init?.headers);

        const timestamp =
          headers.get('x-broker-timestamp')!;

        const nonce =
          headers.get('x-broker-nonce')!;

        const body = JSON.stringify({
          success: false,
          error: 'TOOL_NOT_FOUND',
          message: 'Unknown tool',
        });

        return createSignedResponse(
          404,
          body,
          timestamp,
          nonce
        );
      },
    });

    await assert.rejects(
      executor.execute(CONFIG, {}, 'missing-tool'),
      /Broker rejected execution: TOOL_NOT_FOUND/
    );
  });

  it('rejects unsigned authentication failures', async () => {
    const executor = new BrokerContainerExecutor({
      baseUrl: 'http://localhost:8080',
      secret: SECRET,

      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            success: false,
            error: 'UNAUTHORIZED',
            message: 'Broker authentication failed',
          }),
          { status: 401 }
        ),
    });

    await assert.rejects(
      executor.execute(CONFIG, {}, 'echo'),
      /not authenticated/
    );
  });

  it('rejects non-local HTTP broker URLs', () => {
    assert.throws(
      () =>
        new BrokerContainerExecutor({
          baseUrl: 'http://example.com',
          secret: SECRET,
        }),
      /requires HTTPS/
    );
  });

  it('rejects broker URLs containing a path', () => {
    assert.throws(
      () =>
        new BrokerContainerExecutor({
          baseUrl: 'http://localhost:8080/api',
          secret: SECRET,
        }),
      /only an origin/
    );
  });

  it('rejects transport failures', async () => {
    const executor = new BrokerContainerExecutor({
      baseUrl: 'http://localhost:8080',
      secret: SECRET,

      fetchImpl: async () => {
        throw new Error('Connection refused');
      },
    });

    await assert.rejects(
      executor.execute(CONFIG, {}, 'echo'),
      /failed or timed out/
    );
  });

  it('rejects oversized broker responses before buffering them completely', async () => {
    const executor = new BrokerContainerExecutor({
      baseUrl: 'http://localhost:8080',
      secret: SECRET,

      fetchImpl: async () => {
        const maxResponseBytes =
          1024 * 1024 * 6 + 16 * 1024;

        const oversizedBody = new Uint8Array(
          maxResponseBytes + 1
        );

        return new Response(oversizedBody, {
          status: 200,
        });
      },
    });

    await assert.rejects(
      executor.execute(CONFIG, {}, 'echo'),
      /response exceeds maximum size/
    );
  });

  it('rejects authenticated responses containing invalid UTF-8', async () => {
    const executor = new BrokerContainerExecutor({
      baseUrl: 'http://localhost:8080',
      secret: SECRET,

      fetchImpl: async (_url, init) => {
        const headers = new Headers(init?.headers);

        const timestamp =
          headers.get('x-broker-timestamp')!;

        const nonce =
          headers.get('x-broker-nonce')!;

        const invalidUtf8 = new Uint8Array([
          0x7b,
          0xff,
          0x7d,
        ]);

        const signature = signBrokerResponse(
          SECRET,
          'POST',
          '/execute',
          200,
          { timestamp, nonce },
          invalidUtf8
        );

        return new Response(invalidUtf8, {
          status: 200,
          headers: {
            'x-broker-response-signature': signature,
          },
        });
      },
    });

    await assert.rejects(
      executor.execute(CONFIG, {}, 'echo'),
      /not valid UTF-8/
    );
  });

});
