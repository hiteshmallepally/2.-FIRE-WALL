
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, describe, it } from 'node:test';

import { AuthService } from '../../src/auth/service.ts';
import { PostgresAuthRepository } from '../../src/auth/postgres_repository.ts';
import { createPgPool, runMigrations } from '../../src/db/postgres.ts';

describe(
    'PostgreSQL authentication integration',
    { skip: !process.env.DATABASE_URL },
    () => {
        const tenantIds: string[] = [];
        const testIps: string[] = [];

        const pool = createPgPool();
        const repo = new PostgresAuthRepository(pool);

        before(async () => {
            await runMigrations(pool);
        });

        after(async () => {
            try {
                for (const ip of testIps) {
                    await pool.query(
                        'DELETE FROM login_rate_limits WHERE ip_address = $1',
                        [ip]
                    );
                }

                for (const tenantId of tenantIds) {
                    await pool.query(
                        'DELETE FROM tenants WHERE id = $1',
                        [tenantId]
                    );
                }
            } finally {
                await pool.end();
            }
        });

        it('persists registration, verification, login and refresh-token replay protection', async () => {
            const suffix = crypto.randomUUID();
            const tenantId = `integration-${suffix}`;
            const email = `auth-${suffix}@example.com`;

            tenantIds.push(tenantId);

            const auth = new AuthService(repo);

            const registered = await auth.register(
                email,
                'StrongPass!123',
                tenantId
            );

            const storedUser = await repo.findUserById(registered.userId);

            assert.ok(storedUser);
            assert.equal(storedUser.email, email);
            assert.equal(storedUser.emailVerified, false);

            assert.equal(
                await auth.verifyEmail(email, 'incorrect-token'),
                false
            );

            assert.equal(
                await auth.verifyEmail(email, registered.verificationToken),
                true
            );

            const verifiedUser = await repo.findUserByEmail(email);

            assert.ok(verifiedUser);
            assert.equal(verifiedUser.emailVerified, true);
            assert.equal(verifiedUser.verificationTokenHash, undefined);

            const session = await auth.login(
                email,
                'StrongPass!123',
                '127.0.0.1'
            );

            const accessIdentity = await auth.verifyAccessToken(
                session.accessToken
            );

            assert.deepEqual(accessIdentity, {
                userId: registered.userId,
                tenantId,
                role: 'owner',
            });

            const rotated = await auth.rotateRefreshToken(
                session.sessionId,
                session.refreshToken
            );

            assert.ok(rotated.refreshToken);
            assert.notEqual(rotated.refreshToken, session.refreshToken);

            assert.ok(await auth.verifyAccessToken(rotated.accessToken));

            await assert.rejects(
                () =>
                    auth.rotateRefreshToken(
                        session.sessionId,
                        session.refreshToken
                    ),
                /reuse detected/
            );

            assert.equal(
                await auth.verifyAccessToken(rotated.accessToken),
                null
            );

            const dbSession = await pool.query(
                'SELECT revoked FROM sessions WHERE session_id = $1::uuid',
                [session.sessionId]
            );

            assert.equal(dbSession.rows[0].revoked, true);

            const history = await pool.query(
                `SELECT token_hash
         FROM refresh_token_history
         WHERE session_id = $1::uuid`,
                [session.sessionId]
            );

            assert.equal(history.rowCount, 1);
        });

        it('persists IP login rate limits and resets them after the window', async () => {
            const ip = `integration-${crypto.randomUUID()}`;
            testIps.push(ip);

            let now = Date.now();
            const auth = new AuthService(repo, () => now);

            for (let i = 0; i < 20; i++) {
                await assert.rejects(
                    () =>
                        auth.login(
                            'missing@example.com',
                            'WrongPassword!123',
                            ip
                        ),
                    /Invalid credentials/
                );
            }

            const storedLimit = await pool.query(
                `SELECT attempt_count
         FROM login_rate_limits
         WHERE ip_address = $1`,
                [ip]
            );

            assert.equal(Number(storedLimit.rows[0].attempt_count), 20);

            const secondAuth = new AuthService(repo, () => now);

            await assert.rejects(
                () =>
                    secondAuth.login(
                        'missing@example.com',
                        'WrongPassword!123',
                        ip
                    ),
                /Rate limit exceeded/
            );

            now += 60_001;

            await assert.rejects(
                () =>
                    secondAuth.login(
                        'missing@example.com',
                        'WrongPassword!123',
                        ip
                    ),
                /Invalid credentials/
            );

            const resetLimit = await pool.query(
                `SELECT attempt_count
         FROM login_rate_limits
         WHERE ip_address = $1`,
                [ip]
            );

            assert.equal(Number(resetLimit.rows[0].attempt_count), 1);
        });

        it('enforces IP rate limits under concurrent login requests', async () => {
            const ip = `concurrent-${crypto.randomUUID()}`;
            testIps.push(ip);

            const now = Date.now();
            const auth = new AuthService(repo, () => now);

            const results = await Promise.allSettled(
                Array.from({ length: 40 }, () =>
                    auth.login(
                        'missing@example.com',
                        'WrongPassword!123',
                        ip
                    )
                )
            );

            const allowed = results.filter(
                result =>
                    result.status === 'rejected' &&
                    result.reason instanceof Error &&
                    result.reason.message === 'Invalid credentials'
            );

            const limited = results.filter(
                result =>
                    result.status === 'rejected' &&
                    result.reason instanceof Error &&
                    result.reason.message === 'Rate limit exceeded'
            );

            assert.equal(allowed.length, 20);
            assert.equal(limited.length, 20);

            const storedLimit = await pool.query(
                `SELECT attempt_count
         FROM login_rate_limits
         WHERE ip_address = $1`,
                [ip]
            );

            assert.equal(Number(storedLimit.rows[0].attempt_count), 40);
        });
    }
);
