
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  BrokerAuthError,
  InMemoryNonceReplayStore,
  signBrokerRequest,
  verifyBrokerRequest,
} from '../../../../src/isolation/broker/auth.ts';

const SECRET =
  'firewall-broker-test-secret-32-bytes-minimum';

const NOW = 1_798_700_000_000;
const METHOD = 'POST';
const PATH = '/v1/execute';
const BODY = JSON.stringify({
  version: 1,
  requestId: 'request-123',
  toolId: 'document.parser',
  input: {
    filename: 'sample.pdf',
  },
});

const NONCE = '0123456789abcdef0123456789abcdef';

function createRequest(
  overrides: {
    method?: string;
    path?: string;
    body?: string;
    timestamp?: number;
    nonce?: string;
  } = {}
) {
  const method = overrides.method ?? METHOD;
  const path = overrides.path ?? PATH;
  const body = overrides.body ?? BODY;

  const headers = signBrokerRequest(
    SECRET,
    method,
    path,
    body,
    overrides.timestamp ?? NOW,
    overrides.nonce ?? NONCE
  );

  return {
    method,
    path,
    body,
    headers,
  };
}

describe('Broker Authentication', () => {
  it('accepts a correctly signed request', async () => {
    const store = new InMemoryNonceReplayStore();
    const request = createRequest();

    await assert.doesNotReject(() =>
      verifyBrokerRequest(
        SECRET,
        request,
        store,
        { nowMs: NOW }
      )
    );
  });

  it('rejects a request with a modified body', async () => {
    const store = new InMemoryNonceReplayStore();
    const request = createRequest();

    await assert.rejects(
      () => verifyBrokerRequest(
        SECRET,
        {
          ...request,
          body: BODY + 'tampered',
        },
        store,
        { nowMs: NOW }
      ),
      (error: unknown) =>
        error instanceof BrokerAuthError &&
        error.code === 'INVALID_SIGNATURE'
    );
  });

  it('rejects a request signed for a different HTTP method', async () => {
    const store = new InMemoryNonceReplayStore();
    const request = createRequest();

    await assert.rejects(
      () => verifyBrokerRequest(
        SECRET,
        {
          ...request,
          method: 'PUT',
        },
        store,
        { nowMs: NOW }
      ),
      /signature verification failed/
    );
  });

  it('rejects a request signed for a different path', async () => {
    const store = new InMemoryNonceReplayStore();
    const request = createRequest();

    await assert.rejects(
      () => verifyBrokerRequest(
        SECRET,
        {
          ...request,
          path: '/v1/admin',
        },
        store,
        { nowMs: NOW }
      ),
      /signature verification failed/
    );
  });

  it('rejects a request with an expired timestamp', async () => {
    const store = new InMemoryNonceReplayStore();

    const request = createRequest({
      timestamp: NOW - 60_000,
    });

    await assert.rejects(
      () => verifyBrokerRequest(
        SECRET,
        request,
        store,
        {
          nowMs: NOW,
          maxClockSkewMs: 30_000,
        }
      ),
      (error: unknown) =>
        error instanceof BrokerAuthError &&
        error.code === 'INVALID_TIMESTAMP'
    );
  });

  it('rejects a request with a timestamp too far in the future', async () => {
    const store = new InMemoryNonceReplayStore();

    const request = createRequest({
      timestamp: NOW + 60_000,
    });

    await assert.rejects(
      () => verifyBrokerRequest(
        SECRET,
        request,
        store,
        {
          nowMs: NOW,
          maxClockSkewMs: 30_000,
        }
      ),
      /outside the allowed window/
    );
  });

  it('rejects a reused nonce', async () => {
    const store = new InMemoryNonceReplayStore();
    const firstRequest = createRequest();

    await verifyBrokerRequest(
      SECRET,
      firstRequest,
      store,
      { nowMs: NOW }
    );

    const replayedRequest = createRequest();

    await assert.rejects(
      () => verifyBrokerRequest(
        SECRET,
        replayedRequest,
        store,
        { nowMs: NOW }
      ),
      (error: unknown) =>
        error instanceof BrokerAuthError &&
        error.code === 'REPLAYED_REQUEST'
    );
  });

  it('rejects concurrent requests that reuse the same nonce', async () => {
    const store = new InMemoryNonceReplayStore();

    const first = createRequest();
    const second = createRequest();

    const results = await Promise.allSettled([
      verifyBrokerRequest(
        SECRET,
        first,
        store,
        { nowMs: NOW }
      ),
      verifyBrokerRequest(
        SECRET,
        second,
        store,
        { nowMs: NOW }
      ),
    ]);

    const fulfilled = results.filter(
      (result) => result.status === 'fulfilled'
    );

    const rejected = results.filter(
      (result) => result.status === 'rejected'
    );

    assert.equal(fulfilled.length, 1);
    assert.equal(rejected.length, 1);

    const rejection = rejected[0];

    assert.equal(rejection.status, 'rejected');

    if (rejection.status === 'rejected') {
      assert.equal(
        rejection.reason.code,
        'REPLAYED_REQUEST'
      );
    }
  });

  it('rejects an invalid signature format', async () => {
    const store = new InMemoryNonceReplayStore();
    const request = createRequest();

    await assert.rejects(
      () => verifyBrokerRequest(
        SECRET,
        {
          ...request,
          headers: {
            ...request.headers,
            signature: 'invalid',
          },
        },
        store,
        { nowMs: NOW }
      ),
      /signature format/
    );
  });

  it('rejects an invalid nonce format', async () => {
    const store = new InMemoryNonceReplayStore();
    const request = createRequest();

    await assert.rejects(
      () => verifyBrokerRequest(
        SECRET,
        {
          ...request,
          headers: {
            ...request.headers,
            nonce: 'invalid',
          },
        },
        store,
        { nowMs: NOW }
      ),
      /Invalid broker nonce/
    );
  });

  it('rejects secrets shorter than 32 bytes', () => {
    assert.throws(
      () => signBrokerRequest(
        'short-secret',
        METHOD,
        PATH,
        BODY,
        NOW,
        NONCE
      ),
      (error: unknown) =>
        error instanceof BrokerAuthError &&
        error.code === 'INVALID_SECRET'
    );
  });

  it('rejects invalid signing paths', () => {
    assert.throws(
      () => signBrokerRequest(
        SECRET,
        METHOD,
        'invalid-path',
        BODY,
        NOW,
        NONCE
      ),
      /Invalid HTTP method or request path/
    );
  });

  it('supports signing and verifying raw byte bodies', async () => {
    const store = new InMemoryNonceReplayStore();
    const body = Buffer.from(BODY, 'utf8');

    const headers = signBrokerRequest(
      SECRET,
      METHOD,
      PATH,
      body,
      NOW,
      NONCE
    );

    await assert.doesNotReject(() =>
      verifyBrokerRequest(
        SECRET,
        {
          method: METHOD,
          path: PATH,
          body,
          headers,
        },
        store,
        { nowMs: NOW }
      )
    );
  });

  it('rejects replay at the exact oldest accepted timestamp boundary', async () => {
    const store = new InMemoryNonceReplayStore();

    const request = createRequest({
      timestamp: NOW - 30_000,
    });

    const options = {
      nowMs: NOW,
      maxClockSkewMs: 30_000,
    };

    await assert.doesNotReject(() =>
      verifyBrokerRequest(
        SECRET,
        request,
        store,
        options
      )
    );

    await assert.rejects(
      () => verifyBrokerRequest(
        SECRET,
        request,
        store,
        options
      ),
      (error: unknown) =>
        error instanceof BrokerAuthError &&
        error.code === 'REPLAYED_REQUEST'
    );
  });
});
