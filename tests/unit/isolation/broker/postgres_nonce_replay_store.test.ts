
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import type { Pool } from 'pg';

import {
  PostgresNonceReplayStore,
} from '../../../../src/isolation/broker/postgres_nonce_replay_store.ts';

type QueryResult = {
  rowCount: number | null;
  rows: Array<{ nonce: string }>;
};

class FakePool {
  readonly records = new Map<string, number>();
  readonly queries: string[] = [];

  async query(
    sql: string,
    values: unknown[] = []
  ): Promise<QueryResult> {
    this.queries.push(sql);

    // Simulate opportunistic cleanup.
    if (sql.includes('DELETE FROM broker_nonce_replay')) {
      const nowMs = values[0] as number;
      let deleted = 0;

      for (const [nonce, expiry] of this.records.entries()) {
        if (expiry <= nowMs) {
          this.records.delete(nonce);
          deleted++;
        }
      }

      return {
        rowCount: deleted,
        rows: [],
      };
    }

    // Simulate atomic nonce insertion.
    if (sql.includes('INSERT INTO broker_nonce_replay')) {
      const nonce = values[0] as string;
      const expiresAtMs = values[1] as number;
      const nowMs = values[2] as number;

      const existingExpiry = this.records.get(nonce);

      if (
        existingExpiry !== undefined &&
        existingExpiry > nowMs
      ) {
        return {
          rowCount: 0,
          rows: [],
        };
      }

      this.records.set(nonce, expiresAtMs);

      return {
        rowCount: 1,
        rows: [{ nonce }],
      };
    }

    throw new Error('Unexpected SQL query');
  }
}

const NOW = 1_800_000_000_000;
const EXPIRY = NOW + 30_000;
const NONCE = 'a'.repeat(32);

describe('PostgresNonceReplayStore', () => {
  it('accepts a nonce on first use', async () => {
    const pool = new FakePool();

    const store = new PostgresNonceReplayStore(
      pool as unknown as Pool
    );

    const result = await store.consume(
      NONCE,
      EXPIRY,
      NOW
    );

    assert.equal(result, true);
  });

  it('rejects a duplicate nonce before expiry', async () => {
    const pool = new FakePool();

    const store = new PostgresNonceReplayStore(
      pool as unknown as Pool
    );

    assert.equal(
      await store.consume(NONCE, EXPIRY, NOW),
      true
    );

    assert.equal(
      await store.consume(NONCE, EXPIRY, NOW + 1),
      false
    );
  });

  it('accepts an expired nonce again', async () => {
    const pool = new FakePool();

    const store = new PostgresNonceReplayStore(
      pool as unknown as Pool
    );

    assert.equal(
      await store.consume(NONCE, EXPIRY, NOW),
      true
    );

    assert.equal(
      await store.consume(
        NONCE,
        EXPIRY + 60_000,
        EXPIRY
      ),
      true
    );
  });

  it('rejects duplicate concurrent calls in the fake store', async () => {
    const pool = new FakePool();

    const store = new PostgresNonceReplayStore(
      pool as unknown as Pool
    );

    const results = await Promise.all([
      store.consume(NONCE, EXPIRY, NOW),
      store.consume(NONCE, EXPIRY, NOW),
    ]);

    assert.deepEqual(results, [true, false]);
  });

  it('uses an atomic PostgreSQL conflict query', async () => {
    const pool = new FakePool();

    const store = new PostgresNonceReplayStore(
      pool as unknown as Pool
    );

    await store.consume(NONCE, EXPIRY, NOW);

    // Query 1: expired record cleanup.
    // Query 2: atomic nonce insertion.
    assert.equal(pool.queries.length, 2);

    assert.match(
      pool.queries[1],
      /ON CONFLICT \(nonce\)\s+DO UPDATE/
    );

    assert.match(
      pool.queries[1],
      /WHERE broker_nonce_replay\.expires_at_ms <=/
    );
  });

  it('rejects malformed nonce values', async () => {
    const pool = new FakePool();

    const store = new PostgresNonceReplayStore(
      pool as unknown as Pool
    );

    await assert.rejects(
      () => store.consume(
        'invalid-nonce',
        EXPIRY,
        NOW
      ),
      /Invalid broker nonce/
    );
  });

  it('rejects invalid timestamps', async () => {
    const pool = new FakePool();

    const store = new PostgresNonceReplayStore(
      pool as unknown as Pool
    );

    await assert.rejects(
      () => store.consume(NONCE, -1, NOW),
      /Invalid nonce expiration/
    );
  });

  it('prunes expired nonce records during consumption', async () => {
    const pool = new FakePool();

    const store = new PostgresNonceReplayStore(
      pool as unknown as Pool
    );

    const firstNonce = 'a'.repeat(32);
    const secondNonce = 'b'.repeat(32);

    await store.consume(
      firstNonce,
      NOW + 1_000,
      NOW
    );

    assert.equal(pool.records.size, 1);

    await store.consume(
      secondNonce,
      NOW + 2_000,
      NOW + 1_000
    );

    assert.equal(pool.records.has(firstNonce), false);
    assert.equal(pool.records.has(secondNonce), true);
    assert.equal(pool.records.size, 1);
  });

  it('preserves non-expired nonce records during cleanup', async () => {
    const pool = new FakePool();

    const store = new PostgresNonceReplayStore(
      pool as unknown as Pool
    );

    const firstNonce = 'a'.repeat(32);
    const secondNonce = 'b'.repeat(32);

    await store.consume(
      firstNonce,
      EXPIRY,
      NOW
    );

    await store.consume(
      secondNonce,
      EXPIRY + 1_000,
      NOW + 1
    );

    assert.equal(pool.records.has(firstNonce), true);
    assert.equal(pool.records.has(secondNonce), true);
    assert.equal(pool.records.size, 2);
  });
});
