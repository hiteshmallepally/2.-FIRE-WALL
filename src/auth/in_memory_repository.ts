
import type { ApiKeyRecord, AuthRepository, SessionRecord, UserRecord } from './repository.ts';

export class InMemoryAuthRepository implements AuthRepository {
  private readonly users = new Map<string, UserRecord>();
  private readonly usersByEmail = new Map<string, string>();
  private readonly sessions = new Map<string, SessionRecord>();
  private readonly accessIndex = new Map<string, string>();
  private readonly refreshHistory = new Set<string>();
  private readonly apiKeys = new Map<string, ApiKeyRecord>();

  private readonly loginRateLimits = new Map<
    string,
    { count: number; resetAt: number }
  >();

  async createTenantAndUser(_tenantId: string, user: UserRecord): Promise<void> {
    if (this.usersByEmail.has(user.email)) throw new Error('Email already registered');
    this.users.set(user.id, user);
    this.usersByEmail.set(user.email, user.id);
  }

  async findUserByEmail(email: string): Promise<UserRecord | null> {
    const id = this.usersByEmail.get(email);
    return id ? this.users.get(id) ?? null : null;
  }

  async findUserById(userId: string): Promise<UserRecord | null> {
    return this.users.get(userId) ?? null;
  }

  async updateUser(user: UserRecord): Promise<void> {
    this.users.set(user.id, user);
  }

  async createSession(session: SessionRecord): Promise<void> {
    this.sessions.set(session.sessionId, session);
    this.accessIndex.set(session.accessTokenHash, session.sessionId);
  }

  async findSessionByAccessTokenHash(accessTokenHash: string): Promise<SessionRecord | null> {
    const sid = this.accessIndex.get(accessTokenHash);
    return sid ? this.sessions.get(sid) ?? null : null;
  }

  async rotateRefreshTokenAtomic(
    sessionId: string,
    expectedRefreshHash: string,
    newRefreshHash: string,
    newAccessHash: string
  ): Promise<'OK' | 'INVALID' | 'REPLAY_REVOKED'> {
    const s = this.sessions.get(sessionId);
    if (!s || s.revoked || s.expiresAt < Date.now()) return 'INVALID';

    if (s.refreshTokenHash !== expectedRefreshHash) {
      if (this.refreshHistory.has(expectedRefreshHash)) {
        s.revoked = true;
        return 'REPLAY_REVOKED';
      }
      return 'INVALID';
    }

    this.refreshHistory.add(expectedRefreshHash);
    s.refreshTokenHash = newRefreshHash;
    s.accessTokenHash = newAccessHash;
    this.accessIndex.set(newAccessHash, sessionId);
    return 'OK';
  }

  async revokeSession(sessionId: string): Promise<void> {
    const s = this.sessions.get(sessionId);
    if (s) s.revoked = true;
  }

  async createApiKey(key: ApiKeyRecord): Promise<void> {
    this.apiKeys.set(key.id, key);
  }

  async findApiKeyByHash(keyHash: string): Promise<ApiKeyRecord | null> {
    for (const k of this.apiKeys.values()) {
      if (k.keyHash === keyHash) return k;
    }
    return null;
  }

  async revokeApiKey(tenantId: string, keyId: string): Promise<void> {
    const k = this.apiKeys.get(keyId);
    if (k && k.tenantId === tenantId) k.revoked = true;
  }
  async consumeLoginAttempt(
    ip: string,
    now: number,
    limit: number,
    windowMs: number
  ): Promise<boolean> {
    const state = this.loginRateLimits.get(ip);

    if (!state || state.resetAt <= now) {
      this.loginRateLimits.set(ip, {
        count: 1,
        resetAt: now + windowMs,
      });

      return true;
    }

    state.count += 1;

    return state.count <= limit;
  }
}