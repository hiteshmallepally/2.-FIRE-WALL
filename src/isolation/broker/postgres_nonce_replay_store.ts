import type { Pool } from 'pg';

import type {
  NonceReplayStore,
} from './auth.ts';

export class PostgresNonceReplayStore
  implements NonceReplayStore
{
  private readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async consume(
    nonce: string,
    expiresAtMs: number,
    nowMs: number
  ): Promise<boolean> {
    if (
      typeof nonce !== 'string' ||
      !/^[a-f0-9]{32}$/.test(nonce)
    ) {
      throw new Error('Invalid broker nonce');
    }

    if (
      !Number.isSafeInteger(expiresAtMs) ||
      !Number.isSafeInteger(nowMs) ||
      expiresAtMs <= nowMs ||
      nowMs <= 0
    ) {
      throw new Error('Invalid nonce expiration');
    }

    // Opportunistically remove expired replay records.
    await this.pool.query(
      `DELETE FROM broker_nonce_replay
       WHERE expires_at_ms <= $1`,
      [nowMs]
    );

    // The unique constraint and ON CONFLICT operation
    // make nonce consumption atomic across server instances.
    const result = await this.pool.query(
      `INSERT INTO broker_nonce_replay (
         nonce,
         expires_at_ms
       )
       VALUES ($1, $2)
       ON CONFLICT (nonce)
       DO UPDATE SET
         expires_at_ms = EXCLUDED.expires_at_ms
       WHERE broker_nonce_replay.expires_at_ms <= $3
       RETURNING nonce`,
      [
        nonce,
        expiresAtMs,
        nowMs,
      ]
    );

    return result.rowCount === 1;
  }
}