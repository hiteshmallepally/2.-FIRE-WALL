
import type { Pool } from 'pg';
import type {
  ApiKeyRecord,
  AuthRepository,
  SessionRecord,
  UserRecord,
} from './repository.ts';

export class PostgresAuthRepository implements AuthRepository {
  private readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async createTenantAndUser(
    tenantId: string,
    user: UserRecord
  ): Promise<void> {
    const client = await this.pool.connect();

    try {
      await client.query('BEGIN');

      await client.query(
        `INSERT INTO tenants (id, name)
         VALUES ($1, $2)
         ON CONFLICT (id) DO NOTHING`,
        [tenantId, tenantId]
      );

      await client.query(
        `INSERT INTO users (
          id, tenant_id, email, password_hash, role,
          email_verified, verification_token_hash,
          mfa_enabled, recovery_code_hashes
        )
        VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)`,
        [
          user.id,
          user.tenantId,
          user.email,
          user.passwordHash,
          user.role,
          user.emailVerified,
          user.verificationTokenHash ?? null,
          user.mfaEnabled,
          JSON.stringify(user.recoveryCodeHashes),
        ]
      );

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async findUserByEmail(email: string): Promise<UserRecord | null> {
    const res = await this.pool.query(
      'SELECT * FROM users WHERE email = $1',
      [email]
    );

    if (res.rowCount === 0) return null;

    return this.mapUser(res.rows[0]);
  }

  async findUserById(userId: string): Promise<UserRecord | null> {
    const res = await this.pool.query(
      'SELECT * FROM users WHERE id = $1::uuid',
      [userId]
    );

    if (res.rowCount === 0) return null;

    return this.mapUser(res.rows[0]);
  }

  async updateUser(user: UserRecord): Promise<void> {
    await this.pool.query(
      `UPDATE users
       SET email_verified = $2,
           verification_token_hash = $3,
           mfa_enabled = $4,
           totp_secret = $5,
           recovery_code_hashes = $6::jsonb,
           failed_attempts = $7,
           locked_until = $8
       WHERE id = $1::uuid`,
      [
        user.id,
        user.emailVerified,
        user.verificationTokenHash ?? null,
        user.mfaEnabled,
        user.totpSecret ?? null,
        JSON.stringify(user.recoveryCodeHashes),
        user.failedAttempts,
        user.lockedUntil ? new Date(user.lockedUntil) : null,
      ]
    );
  }

  async createSession(session: SessionRecord): Promise<void> {
    await this.pool.query(
      `INSERT INTO sessions (
        session_id, user_id, tenant_id, role,
        refresh_token_hash, access_token_hash,
        revoked, expires_at
      )
      VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8)`,
      [
        session.sessionId,
        session.userId,
        session.tenantId,
        session.role,
        session.refreshTokenHash,
        session.accessTokenHash,
        session.revoked,
        new Date(session.expiresAt),
      ]
    );
  }

  async findSessionByAccessTokenHash(
    accessTokenHash: string
  ): Promise<SessionRecord | null> {
    const res = await this.pool.query(
      'SELECT * FROM sessions WHERE access_token_hash = $1',
      [accessTokenHash]
    );

    if (res.rowCount === 0) return null;

    const r = res.rows[0];

    return {
      sessionId: r.session_id,
      userId: r.user_id,
      tenantId: r.tenant_id,
      role: r.role ?? 'owner',
      refreshTokenHash: r.refresh_token_hash,
      accessTokenHash: r.access_token_hash,
      revoked: Boolean(r.revoked),
      expiresAt: new Date(r.expires_at).getTime(),
      createdAt: new Date(r.created_at).toISOString(),
    };
  }

  async rotateRefreshTokenAtomic(
    sessionId: string,
    expectedRefreshHash: string,
    newRefreshHash: string,
    newAccessHash: string
  ): Promise<'OK' | 'INVALID' | 'REPLAY_REVOKED'> {
    const client = await this.pool.connect();

    try {
      await client.query('BEGIN');

      const res = await client.query(
        `SELECT refresh_token_hash, revoked, expires_at
         FROM sessions
         WHERE session_id = $1::uuid
         FOR UPDATE`,
        [sessionId]
      );

      if (res.rowCount === 0) {
        await client.query('ROLLBACK');
        return 'INVALID';
      }

      const row = res.rows[0];

      if (
        row.revoked ||
        new Date(row.expires_at).getTime() < Date.now()
      ) {
        await client.query('ROLLBACK');
        return 'INVALID';
      }

      if (row.refresh_token_hash !== expectedRefreshHash) {
        const hist = await client.query(
          'SELECT 1 FROM refresh_token_history WHERE token_hash = $1',
          [expectedRefreshHash]
        );

        if (hist.rowCount && hist.rowCount > 0) {
          await client.query(
            'UPDATE sessions SET revoked = TRUE WHERE session_id = $1::uuid',
            [sessionId]
          );

          await client.query('COMMIT');

          return 'REPLAY_REVOKED';
        }

        await client.query('ROLLBACK');
        return 'INVALID';
      }

      await client.query(
        `INSERT INTO refresh_token_history (token_hash, session_id)
         VALUES ($1, $2::uuid)
         ON CONFLICT DO NOTHING`,
        [expectedRefreshHash, sessionId]
      );

      await client.query(
        `UPDATE sessions
         SET refresh_token_hash = $2,
             access_token_hash = $3
         WHERE session_id = $1::uuid`,
        [sessionId, newRefreshHash, newAccessHash]
      );

      await client.query('COMMIT');

      return 'OK';
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async revokeSession(sessionId: string): Promise<void> {
    await this.pool.query(
      'UPDATE sessions SET revoked = TRUE WHERE session_id = $1::uuid',
      [sessionId]
    );
  }

  async createApiKey(key: ApiKeyRecord): Promise<void> {
    await this.pool.query(
      `INSERT INTO api_keys (
        id, tenant_id, name, key_hash,
        scopes, expires_at, revoked
      )
      VALUES ($1::uuid, $2, $3, $4, $5::jsonb, $6, $7)`,
      [
        key.id,
        key.tenantId,
        key.name,
        key.keyHash,
        JSON.stringify(key.scopes),
        new Date(key.expiresAt),
        key.revoked,
      ]
    );
  }

  async findApiKeyByHash(
    keyHash: string
  ): Promise<ApiKeyRecord | null> {
    const res = await this.pool.query(
      'SELECT * FROM api_keys WHERE key_hash = $1',
      [keyHash]
    );

    if (res.rowCount === 0) return null;

    const r = res.rows[0];

    return {
      id: r.id,
      tenantId: r.tenant_id,
      name: r.name,
      keyHash: r.key_hash,
      scopes: r.scopes as string[],
      expiresAt: new Date(r.expires_at).getTime(),
      revoked: Boolean(r.revoked),
      createdAt: new Date(r.created_at).toISOString(),
    };
  }

  async revokeApiKey(
    tenantId: string,
    keyId: string
  ): Promise<void> {
    await this.pool.query(
      `UPDATE api_keys
       SET revoked = TRUE
       WHERE id = $1::uuid AND tenant_id = $2`,
      [keyId, tenantId]
    );
  }

  async consumeLoginAttempt(
    ip: string,
    now: number,
    limit: number,
    windowMs: number
  ): Promise<boolean> {
    const resetAt = new Date(now + windowMs);
    const currentTime = new Date(now);

    const result = await this.pool.query(
      `INSERT INTO login_rate_limits (
        ip_address, attempt_count, reset_at
      )
      VALUES ($1, 1, $2)
      ON CONFLICT (ip_address)
      DO UPDATE SET
        attempt_count = CASE
          WHEN login_rate_limits.reset_at <= $3
          THEN 1
          ELSE login_rate_limits.attempt_count + 1
        END,
        reset_at = CASE
          WHEN login_rate_limits.reset_at <= $3
          THEN $2
          ELSE login_rate_limits.reset_at
        END
      RETURNING attempt_count`,
      [ip, resetAt, currentTime]
    );

    return Number(result.rows[0].attempt_count) <= limit;
  }

  private mapUser(r: Record<string, unknown>): UserRecord {
    return {
      id: String(r.id),
      tenantId: String(r.tenant_id),
      email: String(r.email),
      passwordHash: String(r.password_hash),
      role: r.role as UserRecord['role'],
      emailVerified: Boolean(r.email_verified),
      verificationTokenHash: r.verification_token_hash
        ? String(r.verification_token_hash)
        : undefined,
      mfaEnabled: Boolean(r.mfa_enabled),
      totpSecret: r.totp_secret
        ? String(r.totp_secret)
        : undefined,
      recoveryCodeHashes: (r.recovery_code_hashes as string[]) ?? [],
      failedAttempts: Number(r.failed_attempts ?? 0),
      lockedUntil: r.locked_until
        ? new Date(String(r.locked_until)).getTime()
        : undefined,
      createdAt: new Date(String(r.created_at)).toISOString(),
    };
  }
}
