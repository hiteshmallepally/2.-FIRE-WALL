
import crypto from 'node:crypto';
import {
  decryptTotpSecret,
  encryptTotpSecret,
  generateOpaqueToken,
  generateTotpSecret,
  hashPassword,
  hashToken,
  verifyPassword,
  verifyTotpCode,
} from './crypto.ts';
import type { AuthRepository, ApiKeyRecord, UserRecord } from './repository.ts';
import { InMemoryAuthRepository } from './in_memory_repository.ts';

export class AuthService {
  private readonly repo: AuthRepository;
  private readonly clock: () => number;
  private readonly loginRateLimit = 20;
  private readonly loginRateWindowMs = 60_000;

  constructor(
    repo?: AuthRepository,
    clock: () => number = Date.now
  ) {
    if (!repo && process.env.NODE_ENV === 'production') {
      throw new Error('PostgresAuthRepository must be injected in production');
    }
    this.repo = repo ?? new InMemoryAuthRepository();
    this.clock = clock;
  }

  async register(
    email: string,
    password: string,
    tenantId: string,
    role: UserRecord['role'] = 'owner'
  ): Promise<{ userId: string; verificationToken: string }> {
    const normEmail = email.trim().toLowerCase();
    const existing = await this.repo.findUserByEmail(normEmail);
    if (existing) {
      throw new Error('Email already registered');
    }
    const verificationToken = generateOpaqueToken(24);
    const userId = crypto.randomUUID();
    const user: UserRecord = {
      id: userId,
      tenantId,
      email: normEmail,
      passwordHash: hashPassword(password),
      role,
      emailVerified: false,
      verificationTokenHash: hashToken(verificationToken),
      mfaEnabled: false,
      recoveryCodeHashes: [],
      failedAttempts: 0,
      createdAt: new Date().toISOString(),
    };
    await this.repo.createTenantAndUser(tenantId, user);
    return { userId, verificationToken };
  }

  async verifyEmail(email: string, token: string): Promise<boolean> {
    const user = await this.repo.findUserByEmail(email.trim().toLowerCase());
    if (!user || !user.verificationTokenHash || user.verificationTokenHash !== hashToken(token)) {
      return false;
    }
    user.emailVerified = true;
    user.verificationTokenHash = undefined;
    await this.repo.updateUser(user);
    return true;
  }


  async login(
    email: string,
    password: string,
    ip = '127.0.0.1',
    totpCode?: string
  ): Promise<{
    sessionId: string;
    accessToken: string;
    refreshToken: string;
    userId: string;
    tenantId: string;
    role: string;
  }> {
    const now = this.clock();

    // Atomically count every login request from this IP.
    const allowed = await this.repo.consumeLoginAttempt(
      ip,
      now,
      this.loginRateLimit,
      this.loginRateWindowMs
    );

    if (!allowed) {
      throw new Error('Rate limit exceeded');
    }

    const user = await this.repo.findUserByEmail(
      email.trim().toLowerCase()
    );

    if (!user) {
      throw new Error('Invalid credentials');
    }

    if (!user.emailVerified) {
      throw new Error('Invalid credentials or unverified account');
    }

    if (user.lockedUntil && user.lockedUntil > now) {
      throw new Error('Account temporarily locked due to failed login attempts');
    }

    if (!verifyPassword(password, user.passwordHash)) {
      user.failedAttempts += 1;

      if (user.failedAttempts >= 5) {
        user.lockedUntil = now + 15 * 60 * 1000;
      }

      await this.repo.updateUser(user);

      throw new Error('Invalid credentials');
    }

    if (user.mfaEnabled) {
      if (
        !totpCode ||
        !user.totpSecret ||
        !verifyTotpCode(decryptTotpSecret(user.totpSecret), totpCode)
      ) {
        throw new Error('Valid MFA code required');
      }
    }

    user.failedAttempts = 0;
    user.lockedUntil = undefined;
    await this.repo.updateUser(user);

    const refreshToken = generateOpaqueToken(32);
    const accessToken = generateOpaqueToken(32);
    const sessionId = crypto.randomUUID();

    await this.repo.createSession({
      sessionId,
      userId: user.id,
      tenantId: user.tenantId,
      role: user.role,
      refreshTokenHash: hashToken(refreshToken),
      accessTokenHash: hashToken(accessToken),
      revoked: false,
      expiresAt: now + 7 * 24 * 60 * 60 * 1000,
      createdAt: new Date().toISOString(),
    });

    return {
      sessionId,
      accessToken,
      refreshToken,
      userId: user.id,
      tenantId: user.tenantId,
      role: user.role,
    };
  }


  async rotateRefreshToken(sessionId: string, refreshToken: string): Promise<{ refreshToken: string; accessToken: string }> {
    const newRefresh = generateOpaqueToken(32);
    const newAccess = generateOpaqueToken(32);

    const outcome = await this.repo.rotateRefreshTokenAtomic(
      sessionId,
      hashToken(refreshToken),
      hashToken(newRefresh),
      hashToken(newAccess)
    );

    if (outcome === 'INVALID') throw new Error('Session invalid or expired');
    if (outcome === 'REPLAY_REVOKED') throw new Error('Refresh token reuse detected; session revoked');

    return { refreshToken: newRefresh, accessToken: newAccess };
  }

  async verifyAccessToken(token: string): Promise<{ userId: string; tenantId: string; role: string } | null> {
    const session = await this.repo.findSessionByAccessTokenHash(hashToken(token));
    if (!session || session.revoked || session.expiresAt < Date.now()) return null;
    return { userId: session.userId, tenantId: session.tenantId, role: session.role };
  }

  async revokeSession(sessionId: string): Promise<void> {
    await this.repo.revokeSession(sessionId);
  }

  async beginMfaEnrollment(userId: string): Promise<{ secret: string; recoveryCodes: string[] }> {
    const user = await this.repo.findUserById(userId);
    if (!user) throw new Error('User not found');

    const secret = generateTotpSecret();
    const recoveryCodes = Array.from({ length: 6 }, () => generateOpaqueToken(6));

    user.totpSecret = encryptTotpSecret(secret);
    user.mfaEnabled = false;
    user.recoveryCodeHashes = recoveryCodes.map(hashToken);

    await this.repo.updateUser(user);
    return { secret, recoveryCodes };
  }

  async confirmMfaEnrollment(userId: string, code: string): Promise<boolean> {
    const user = await this.repo.findUserById(userId);
    if (!user || !user.totpSecret) return false;
    if (!verifyTotpCode(decryptTotpSecret(user.totpSecret), code)) return false;

    user.mfaEnabled = true;
    await this.repo.updateUser(user);
    return true;
  }

  async consumeRecoveryCode(userId: string, code: string): Promise<boolean> {
    const user = await this.repo.findUserById(userId);
    if (!user) return false;

    const h = hashToken(code);
    const idx = user.recoveryCodeHashes.indexOf(h);
    if (idx === -1) return false;

    user.recoveryCodeHashes.splice(idx, 1);
    await this.repo.updateUser(user);
    return true;
  }

  async enableMfa(userId: string): Promise<{ secret: string; recoveryCodes: string[] }> {
    const user = await this.repo.findUserById(userId);
    if (!user) throw new Error('User not found');

    const secret = generateTotpSecret();
    const recoveryCodes = Array.from({ length: 6 }, () => generateOpaqueToken(6));

    user.totpSecret = encryptTotpSecret(secret);
    user.mfaEnabled = true;
    user.recoveryCodeHashes = recoveryCodes.map(hashToken);

    await this.repo.updateUser(user);
    return { secret, recoveryCodes };
  }

  async createApiKey(tenantId: string, name: string, scopes: string[], ttlDays = 90): Promise<{ id: string; rawKey: string }> {
    const rawKey = `tcf_${generateOpaqueToken(24)}`;
    const id = crypto.randomUUID();

    await this.repo.createApiKey({
      id,
      tenantId,
      name,
      keyHash: hashToken(rawKey),
      scopes,
      expiresAt: Date.now() + ttlDays * 86_400_000,
      revoked: false,
      createdAt: new Date().toISOString(),
    });

    return { id, rawKey };
  }

  async verifyApiKey(rawKey: string): Promise<ApiKeyRecord | null> {
    const key = await this.repo.findApiKeyByHash(hashToken(rawKey));
    if (!key || key.revoked || key.expiresAt <= Date.now()) return null;
    return key;
  }

  async revokeApiKey(tenantId: string, keyId: string): Promise<void> {
    await this.repo.revokeApiKey(tenantId, keyId);
  }
}
