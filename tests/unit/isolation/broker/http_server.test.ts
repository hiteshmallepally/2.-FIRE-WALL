
import { createConnection } from 'node:net';
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';

import {
  createBrokerHttpServer,
} from '../../../../src/isolation/broker/http_server.ts';

import {
  signBrokerRequest,
  verifyBrokerResponse,
  InMemoryNonceReplayStore,
} from '../../../../src/isolation/broker/auth.ts';

import {
  BrokerExecutionService,
} from '../../../../src/isolation/broker/execution_service.ts';

import {
  BrokerToolRegistry,
} from '../../../../src/isolation/broker/registry.ts';

import {
  BROKER_PROTOCOL_VERSION,
} from '../../../../src/isolation/broker/protocol.ts';

import type {
  ContainerExecutor,
  ContainerExecutionResult,
  ContainerToolConfig,
} from '../../../../src/isolation/types.ts';

const SECRET = 'test-broker-secret-with-at-least-32-bytes';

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
  public shouldFail = false;

  async execute(
    _config: ContainerToolConfig,
    _input: Record<string, unknown>
  ): Promise<ContainerExecutionResult> {
    this.calls += 1;

    if (this.shouldFail) {
      throw new Error('Internal Docker daemon failure');
    }

    return {
      stdout: 'parsed successfully',
      stderr: '',
      exitCode: 0,
    };
  }
}

function createService(executor: FakeExecutor) {
  const registry = new BrokerToolRegistry();

  registry.register('document.parser', CONFIG);

  return new BrokerExecutionService(registry, executor);
}

async function withServer(
  callback: (url: string) => Promise<void>,
  serviceOverride?: BrokerExecutionService,
  bodyTimeoutMs?: number
): Promise<void> {
  const executor = new FakeExecutor();

  const service =
    serviceOverride ?? createService(executor);

  const server = createBrokerHttpServer({
    secret: SECRET,
    replayStore: new InMemoryNonceReplayStore(),
    executionService: service,
    bodyTimeoutMs,
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);

    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const address = server.address() as AddressInfo;
  const url = `http://127.0.0.1:${address.port}`;

  try {
    await callback(url);
  } finally {
    server.closeAllConnections();

    await new Promise<void>((resolve, reject) => {
      server.close((error) => {
        if (error) {
          reject(error);
          return;
        }

        resolve();
      });
    });
  }
}

function createSignedRequestDetails(
  body: string,
  nonce?: string
) {
  const auth = signBrokerRequest(
    SECRET,
    'POST',
    '/execute',
    body,
    Date.now(),
    nonce
  );

  return {
    headers: {
      'content-type': 'application/json',
      'x-broker-timestamp': auth.timestamp,
      'x-broker-nonce': auth.nonce,
      'x-broker-signature': auth.signature,
    },
    requestAuth: {
      timestamp: auth.timestamp,
      nonce: auth.nonce,
    },
  };
}

function createSignedHeaders(
  body: string,
  nonce?: string
): Record<string, string> {
  return createSignedRequestDetails(body, nonce).headers;
}

async function sendSignedRequest(
  url: string,
  body: string,
  nonce?: string
): Promise<Response> {
  return fetch(`${url}/execute`, {
    method: 'POST',
    headers: createSignedHeaders(body, nonce),
    body,
  });
}

describe('Broker HTTP Server', () => {
  it('executes a valid authenticated broker request', async () => {
    const executor = new FakeExecutor();
    const service = createService(executor);

    await withServer(async (url) => {
      const body = JSON.stringify(REQUEST);
      const signed = createSignedRequestDetails(body);

      const response = await fetch(`${url}/execute`, {
        method: 'POST',
        headers: signed.headers,
        body,
      });

      const responseBody = await response.json();

      assert.equal(response.status, 200);
      assert.equal(responseBody.success, true);
      assert.equal(responseBody.requestId, REQUEST.requestId);

      assert.deepEqual(responseBody.result, {
        stdout: 'parsed successfully',
        stderr: '',
        exitCode: 0,
      });

      assert.equal(executor.calls, 1);
    }, service);
  });

  it('verifies a valid authenticated response signature', async () => {
    await withServer(async (url) => {
      const body = JSON.stringify(REQUEST);
      const signed = createSignedRequestDetails(body);

      const response = await fetch(`${url}/execute`, {
        method: 'POST',
        headers: signed.headers,
        body,
      });

      const responseText = await response.text();

      const responseSignature =
        response.headers.get('x-broker-response-signature');

      assert.equal(response.status, 200);
      assert.ok(responseSignature);
      assert.match(responseSignature, /^[a-f0-9]{64}$/);

      assert.doesNotThrow(() => {
        verifyBrokerResponse(
          SECRET,
          'POST',
          '/execute',
          response.status,
          signed.requestAuth,
          Buffer.from(responseText, 'utf8'),
          responseSignature
        );
      });
    });
  });

  it('rejects tampered response body, status and request nonce', async () => {
    await withServer(async (url) => {
      const body = JSON.stringify(REQUEST);
      const signed = createSignedRequestDetails(body);

      const response = await fetch(`${url}/execute`, {
        method: 'POST',
        headers: signed.headers,
        body,
      });

      const responseText = await response.text();

      const responseSignature =
        response.headers.get('x-broker-response-signature');

      assert.ok(responseSignature);

      const responseBytes = Buffer.from(
        responseText,
        'utf8'
      );

      assert.doesNotThrow(() => {
        verifyBrokerResponse(
          SECRET,
          'POST',
          '/execute',
          response.status,
          signed.requestAuth,
          responseBytes,
          responseSignature
        );
      });

      assert.throws(() => {
        verifyBrokerResponse(
          SECRET,
          'POST',
          '/execute',
          response.status,
          signed.requestAuth,
          Buffer.from(responseText + 'tampered', 'utf8'),
          responseSignature
        );
      });

      assert.throws(() => {
        verifyBrokerResponse(
          SECRET,
          'POST',
          '/execute',
          403,
          signed.requestAuth,
          responseBytes,
          responseSignature
        );
      });

      assert.throws(() => {
        verifyBrokerResponse(
          SECRET,
          'POST',
          '/execute',
          response.status,
          {
            timestamp: signed.requestAuth.timestamp,
            nonce: 'c'.repeat(32),
          },
          responseBytes,
          responseSignature
        );
      });
    });
  });

  it('verifies the signature of an authenticated invalid JSON response', async () => {
    await withServer(async (url) => {
      const body = '{"version":';
      const signed = createSignedRequestDetails(body);

      const response = await fetch(`${url}/execute`, {
        method: 'POST',
        headers: signed.headers,
        body,
      });

      const responseText = await response.text();

      const responseSignature =
        response.headers.get('x-broker-response-signature');

      assert.equal(response.status, 400);
      assert.ok(responseSignature);

      const responseBody = JSON.parse(responseText);

      assert.equal(responseBody.error, 'INVALID_JSON');

      assert.doesNotThrow(() => {
        verifyBrokerResponse(
          SECRET,
          'POST',
          '/execute',
          response.status,
          signed.requestAuth,
          Buffer.from(responseText, 'utf8'),
          responseSignature
        );
      });
    });
  });

  it('rejects duplicate security-sensitive HTTP headers', async () => {
    await withServer(async (url) => {
      const address = new URL(url);

      const responseText = await new Promise<string>(
        (resolve, reject) => {
          const socket = createConnection({
            host: '127.0.0.1',
            port: Number(address.port),
          });

          let response = '';

          socket.setEncoding('utf8');

          socket.setTimeout(5000, () => {
            socket.destroy(
              new Error('Raw HTTP request timed out')
            );
          });

          socket.on('connect', () => {
            socket.write([
              'POST /execute HTTP/1.1',
              `Host: 127.0.0.1:${address.port}`,
              'Content-Type: application/json',
              'Content-Type: application/json',
              'Content-Length: 2',
              'Connection: close',
              '',
              '{}',
            ].join('\r\n'));
          });

          socket.on('data', (chunk) => {
            response += chunk;
          });

          socket.on('end', () => {
            resolve(response);
          });

          socket.on('error', reject);
        }
      );

      assert.match(responseText, /HTTP\/1\.1 400/);
      assert.match(responseText, /DUPLICATE_HEADERS/);
    });
  });

  it('rejects requests with missing authentication headers', async () => {
    await withServer(async (url) => {
      const response = await fetch(`${url}/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
        },
        body: JSON.stringify(REQUEST),
      });

      const body = await response.json();

      assert.equal(response.status, 401);
      assert.equal(body.error, 'UNAUTHORIZED');
    });
  });

  it('rejects requests with an invalid signature', async () => {
    await withServer(async (url) => {
      const body = JSON.stringify(REQUEST);

      const headers = createSignedHeaders(body);

      headers['x-broker-signature'] = '0'.repeat(64);

      const response = await fetch(`${url}/execute`, {
        method: 'POST',
        headers,
        body,
      });

      assert.equal(response.status, 401);
    });
  });

  it('rejects replayed requests', async () => {
    await withServer(async (url) => {
      const body = JSON.stringify(REQUEST);

      const nonce = 'b'.repeat(32);

      const firstResponse = await sendSignedRequest(
        url,
        body,
        nonce
      );

      const secondResponse = await sendSignedRequest(
        url,
        body,
        nonce
      );

      const secondBody = await secondResponse.json();

      assert.equal(firstResponse.status, 200);
      assert.equal(secondResponse.status, 401);
      assert.equal(secondBody.error, 'REPLAYED_REQUEST');
    });
  });

  it('rejects invalid JSON after authentication', async () => {
    await withServer(async (url) => {
      const body = '{"version":';

      const response = await sendSignedRequest(url, body);

      const responseBody = await response.json();

      assert.equal(response.status, 400);
      assert.equal(responseBody.error, 'INVALID_JSON');
    });
  });

  it('rejects malformed broker protocol requests', async () => {
    await withServer(async (url) => {
      const body = JSON.stringify({
        ...REQUEST,
        dockerCommand: 'untrusted-command',
      });

      const response = await sendSignedRequest(url, body);

      assert.equal(response.status, 400);
    });
  });

  it('rejects unsupported HTTP methods', async () => {
    await withServer(async (url) => {
      const response = await fetch(`${url}/execute`, {
        method: 'GET',
      });

      const body = await response.json();

      assert.equal(response.status, 405);
      assert.equal(body.error, 'METHOD_NOT_ALLOWED');
    });
  });

  it('rejects unknown endpoint paths', async () => {
    await withServer(async (url) => {
      const response = await fetch(`${url}/unknown`, {
        method: 'POST',
      });

      const body = await response.json();

      assert.equal(response.status, 404);
      assert.equal(body.error, 'NOT_FOUND');
    });
  });

  it('rejects unsupported content types', async () => {
    await withServer(async (url) => {
      const response = await fetch(`${url}/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'text/plain',
        },
        body: 'invalid',
      });

      const body = await response.json();

      assert.equal(response.status, 415);
      assert.equal(body.error, 'UNSUPPORTED_MEDIA_TYPE');
    });
  });

  it('rejects conflicting Content-Length and Transfer-Encoding headers', async () => {
    const executor = new FakeExecutor();
    const service = createService(executor);

    await withServer(async (url) => {
      const address = new URL(url);

      const responseText = await new Promise<string>(
        (resolve, reject) => {
          const socket = createConnection({
            host: '127.0.0.1',
            port: Number(address.port),
          });

          let response = '';

          socket.setEncoding('utf8');

          socket.setTimeout(5000, () => {
            socket.destroy(
              new Error('Conflicting-framing request timed out')
            );
          });

          socket.on('connect', () => {
            socket.write([
              'POST /execute HTTP/1.1',
              `Host: 127.0.0.1:${address.port}`,
              'Content-Type: application/json',
              'Content-Length: 2',
              'Transfer-Encoding: chunked',
              'Connection: close',
              '',
              '0',
              '',
              '',
            ].join('\r\n'));
          });

          socket.on('data', (chunk) => {
            response += chunk;
          });

          socket.on('end', () => {
            resolve(response);
          });

          socket.on('error', reject);
        }
      );

      assert.match(responseText, /HTTP\/1\.1 400/);
      assert.equal(executor.calls, 0);
    }, service);
  });

  it('rejects oversized request bodies', async () => {
    const executor = new FakeExecutor();
    const service = createService(executor);

    await withServer(async (url) => {
      const address = new URL(url);

      const responseText = await new Promise<string>(
        (resolve, reject) => {
          const socket = createConnection({
            host: '127.0.0.1',
            port: Number(address.port),
          });

          let response = '';
          let settled = false;

          const finish = (error?: Error) => {
            if (settled) return;
            settled = true;

            if (error) {
              reject(error);
            } else {
              resolve(response);
            }
          };

          socket.setEncoding('utf8');

          socket.on('connect', () => {
            socket.write([
              'POST /execute HTTP/1.1',
              `Host: ${address.host}:${address.port}`,
              'Content-Type: application/json',
              `Content-Length: ${1024 * 1024 + 100}`,
              'Connection: close',
              '',
              '',
            ].join('\r\n'));
          });

          socket.on('data', (chunk) => {
            response += chunk;
          });

          socket.on('end', () => finish());
          socket.on('close', () => finish());
          socket.on('error', (error) => finish(error));

          socket.setTimeout(5000, () => {
            socket.destroy(
              new Error('Oversized request test timed out')
            );
          });
        }
      );

      assert.match(responseText, /HTTP\/1\.1 413/);
      assert.match(responseText, /REQUEST_TOO_LARGE/);
      assert.equal(executor.calls, 0);
    }, service);
  });

  it('rejects oversized chunked request bodies', async () => {
    const executor = new FakeExecutor();
    const service = createService(executor);

    await withServer(async (url) => {
      const address = new URL(url);

      const body = Buffer.alloc(
        1024 * 1024 + 100,
        'x'
      );

      const responseText = await new Promise<string>(
        (resolve, reject) => {
          const socket = createConnection({
            host: '127.0.0.1',
            port: Number(address.port),
          });

          let response = '';
          let settled = false;

          const watchdog = setTimeout(() => {
            finish(new Error('Chunked request timed out'));
          }, 5000);

          const finish = (error?: Error) => {
            if (settled) return;
            settled = true;
            clearTimeout(watchdog);

            if (error) reject(error);
            else resolve(response);

            socket.destroy();
          };

          socket.setEncoding('utf8');

          socket.on('connect', () => {
            socket.write([
              'POST /execute HTTP/1.1',
              `Host: ${address.host}:${address.port}`,
              'Content-Type: application/json',
              'Transfer-Encoding: chunked',
              'Connection: close',
              'X-Broker-Timestamp: 1',
              'X-Broker-Nonce: chunked-test-nonce',
              'X-Broker-Signature: invalid-test-signature',
              '',
              '',
            ].join('\r\n'));

            socket.write(
              `${body.length.toString(16)}\r\n`
            );

            socket.write(body);
            socket.write('\r\n0\r\n\r\n');
          });

          socket.on('data', (chunk) => {
            response += chunk;
          });

          socket.on('end', () => finish());
          socket.on('close', () => finish());

          socket.on('error', (error) => {
            if (response.length > 0) {
              finish();
            } else {
              finish(error);
            }
          });
        }
      );

      assert.match(responseText, /HTTP\/1\.1 413/);
      assert.match(responseText, /REQUEST_TOO_LARGE/);
      assert.equal(executor.calls, 0);
    }, service);
  });

  it('returns a validated execution failure without exposing internals', async () => {
    const executor = new FakeExecutor();
    executor.shouldFail = true;

    const service = createService(executor);

    await withServer(async (url) => {
      const body = JSON.stringify(REQUEST);

      const response = await sendSignedRequest(url, body);

      const responseBody = await response.json();

      assert.equal(response.status, 200);
      assert.equal(responseBody.success, false);
      assert.equal(
        responseBody.error.code,
        'EXECUTION_FAILED'
      );

      assert.equal(
        JSON.stringify(responseBody).includes('Docker daemon'),
        false
      );
    }, service);
  });

  it('closes the connection after rejecting an incomplete request body', async () => {
    await withServer(async (url) => {
      const address = new URL(url);

      const responseText = await new Promise<string>(
        (resolve, reject) => {
          const socket = createConnection({
            host: '127.0.0.1',
            port: Number(address.port),
          });

          let response = '';
          let settled = false;

          const finish = (error?: Error) => {
            if (settled) return;
            settled = true;

            if (error) {
              reject(error);
            } else {
              resolve(response);
            }
          };

          socket.setEncoding('utf8');

          socket.setTimeout(5000, () => {
            socket.destroy(
              new Error('Rejected connection did not close')
            );
          });

          socket.on('connect', () => {
            socket.write([
              'POST /execute HTTP/1.1',
              `Host: ${address.host}:${address.port}`,
              'Content-Type: text/plain',
              'Content-Length: 1000000',
              '',
              '',
            ].join('\r\n'));
          });

          socket.on('data', (chunk) => {
            response += chunk;
          });

          socket.on('end', () => finish());
          socket.on('close', () => finish());
          socket.on('error', (error) => finish(error));
        }
      );

      assert.match(responseText, /HTTP\/1\.1 415/);
      assert.match(responseText, /Connection: close/i);
    });
  });

  it('does not keep an incomplete request open indefinitely', async () => {
    await withServer(async (url) => {
      const address = new URL(url);

      const partialBody = '{"slow":';

      const authHeaders = createSignedHeaders(partialBody);

      const socket = createConnection({
        host: '127.0.0.1',
        port: Number(address.port),
      });

      let responseText = '';

      socket.on('data', (chunk: Buffer) => {
        responseText += chunk.toString('utf8');
      });

      const closed = new Promise<void>((resolve) => {
        socket.once('close', () => resolve());
      });

      socket.on('error', () => {
        // Connection termination may produce a socket error.
      });

      await new Promise<void>((resolve, reject) => {
        socket.once('connect', resolve);
        socket.once('error', reject);
      });

      socket.write([
        'POST /execute HTTP/1.1',
        `Host: ${address.host}:${address.port}`,
        'Content-Type: application/json',
        'Content-Length: 100',
        `X-Broker-Timestamp: ${authHeaders['x-broker-timestamp']}`,
        `X-Broker-Nonce: ${authHeaders['x-broker-nonce']}`,
        `X-Broker-Signature: ${authHeaders['x-broker-signature']}`,
        'Connection: close',
        '',
        partialBody,
      ].join('\r\n'));

      const result = await Promise.race([
        closed.then(() => 'closed' as const),
        new Promise<'timeout'>((resolve) => {
          setTimeout(() => resolve('timeout'), 3000);
        }),
      ]);

      socket.destroy();

      assert.equal(
        result,
        'closed',
        'Incomplete request connection should be terminated'
      );

      assert.match(
        responseText,
        /HTTP\/1\.1 408/,
        'Server should return HTTP 408 before closing'
      );
    }, undefined, 150);
  });
});
