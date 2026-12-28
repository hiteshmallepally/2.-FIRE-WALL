import crypto from 'node:crypto';
import {
  generateOpaqueToken,
  generateTotpSecret,
  hashPassword,
  hashToken,
  verifyPassword,
  verifyTotpCode,
} from './crypto.ts';

export interface UserRecord {
  id: string;
  tenantId: string;
  email: string;
  passwordHash: string;
  role: 'owner' | 'admin' | 'analyst' | 'developer';
  emailVerified: boolean;
  verificationTokenHash?: string;
  resetTokenHash?: string;
  resetTokenExp?: number;
  mfaEnabled: boolean;
  totpSecret?: string;
  recoveryCodeHashes: string[];
  failedAttempts: number;
  lockedUntil?: number;
  createdAt: string;
}

export interface SessionRecord {
  sessionId: string;
  userId: string;
  tenantId: string;
  refreshTokenHash: string;
  revoked: boolean;
  expiresAt: number;
  createdAt: string;
}

export interface ApiKeyRecord {
  id: string;
  tenantId: string;
  name: string;
  keyHash: string;
  scopes: string[];
  expiresAt: number;
  revoked: boolean;
  createdAt: string;
}

export class AuthService {
  private readonly users = new Map<string, UserRecord>();
  private readonly usersByEmail = new Map<string, string>();
  private readonly sessions = new Map<string, SessionRecord>();
  private readonly accessTokens = new Map<string, { sessionId: string; userId: string; tenantId: string; role: string }>();
  private readonly apiKeys = new Map<string, ApiKeyRecord>();
  private readonly loginAttemptsByIp = new Map<string, { count: number; resetAt: number }>();

  register(
    email: string,
    password: string,
    tenantId: string,
    role: UserRecord['role'] = 'owner'
  ): { userId: string; verificationToken: string } {
    const normEmail = email.trim().toLowerCase();
    if (this.usersByEmail.has(normEmail)) {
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
    this.users.set(userId, user);
    this.usersByEmail.set(normEmail, userId);
    return { userId, verificationToken };
  }

  verifyEmail(email: string, token: string): boolean {
    const userId = this.usersByEmail.get(email.trim().toLowerCase());
    if (!userId) return false;
    const user = this.users.get(userId)!;
    if (!user.verificationTokenHash || user.verificationTokenHash !== hashToken(token)) {
      return false;
    }
    user.emailVerified = true;
    user.verificationTokenHash = undefined;
    return true;
  }

  login(
    email: string,
    password: string,
    ip = '127.0.0.1',
    totpCode?: string
  ): { sessionId: string; accessToken: string; refreshToken: string; userId: string; tenantId: string; role: string } {
    const now = Date.now();
    const ipState = this.loginAttemptsByIp.get(ip);
    if (ipState && ipState.resetAt > now && ipState.count >= 20) {
      throw new Error('Rate limit exceeded for login');
    }

    const userId = this.usersByEmail.get(email.trim().toLowerCase());
    if (!userId) {
      this.recordIpAttempt(ip, now);
      throw new Error('Invalid credentials');
    }
    const user = this.users.get(userId)!;

    if (user.lockedUntil && user.lockedUntil > now) {
      throw new Error('Account temporarily locked due to failed login attempts');
    }

    if (!verifyPassword(password, user.passwordHash)) {
      user.failedAttempts += 1;
      if (user.failedAttempts >= 5) {
        user.lockedUntil = now + 15 * 60 * 1000;
      }
      this.recordIpAttempt(ip, now);
      throw new Error('Invalid credentials');
    }

    if (user.mfaEnabled) {
      if (!totpCode || !user.totpSecret || !verifyTotpCode(user.totpSecret, totpCode)) {
        throw new Error('Valid MFA code required');
      }
    }

    user.failedAttempts = 0;
    user.lockedUntil = undefined;

    const refreshToken = generateOpaqueToken(32);
    const accessToken = generateOpaqueToken(32);
    const sessionId = crypto.randomUUID();
    this.sessions.set(sessionId, {
      sessionId,
      userId: user.id,
      tenantId: user.tenantId,
      refreshTokenHash: hashToken(refreshToken),
      revoked: false,
      expiresAt: now + 7 * 24 * 60 * 60 * 1000,
      createdAt: new Date().toISOString(),
    });
    this.accessTokens.set(hashToken(accessToken), {
      sessionId,
      userId: user.id,
      tenantId: user.tenantId,
      role: user.role,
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

  private recordIpAttempt(ip: string, now: number): void {
    const cur = this.loginAttemptsByIp.get(ip);
    if (!cur || cur.resetAt <= now) {
      this.loginAttemptsByIp.set(ip, { count: 1, resetAt: now + 60_000 });
    } else {
      cur.count += 1;
    }
  }

  rotateRefreshToken(sessionId: string, refreshToken: string): { refreshToken: string; accessToken: string } {
    const session = this.sessions.get(sessionId);
    if (!session || session.revoked || session.expiresAt < Date.now()) {
      throw new Error('Session invalid or expired');
    }
    if (session.refreshTokenHash !== hashToken(refreshToken)) {
      session.revoked = true; // Replay detected: revoke entire session
      throw new Error('Refresh token reuse detected; session revoked');
    }
    const newRefresh = generateOpaqueToken(32);
    const newAccess = generateOpaqueToken(32);
    session.refreshTokenHash = hashToken(newRefresh);
    const user = this.users.get(session.userId);
    this.accessTokens.set(hashToken(newAccess), {
      sessionId: session.sessionId,
      userId: session.userId,
      tenantId: session.tenantId,
      role: user?.role ?? 'owner',
    });
    return { refreshToken: newRefresh, accessToken: newAccess };
  }

  verifyAccessToken(token: string): { userId: string; tenantId: string; role: string } | null {
    const entry = this.accessTokens.get(hashToken(token));
    if (!entry) return null;
    const session = this.sessions.get(entry.sessionId);
    if (!session || session.revoked || session.expiresAt < Date.now()) return null;
    return { userId: entry.userId, tenantId: entry.tenantId, role: entry.role };
  }

  revokeSession(sessionId: string): void {
    const session = this.sessions.get(sessionId);
    if (session) session.revoked = true;
  }

  enableMfa(userId: string): { secret: string; recoveryCodes: string[] } {
    const user = this.users.get(userId);
    if (!user) throw new Error('User not found');
    const secret = generateTotpSecret();
    const recoveryCodes = Array.from({ length: 6 }, () => generateOpaqueToken(6));
    user.totpSecret = secret;
    user.mfaEnabled = true;
    user.recoveryCodeHashes = recoveryCodes.map(hashToken);
    return { secret, recoveryCodes };
  }

  createApiKey(tenantId: string, name: string, scopes: string[], ttlDays = 90): { id: string; rawKey: string } {
    const rawKey = `tcf_${generateOpaqueToken(24)}`;
    const id = crypto.randomUUID();
    this.apiKeys.set(id, {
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

  verifyApiKey(rawKey: string): ApiKeyRecord | null {
    const h = hashToken(rawKey);
    for (const key of this.apiKeys.values()) {
      if (key.keyHash === h && !key.revoked && key.expiresAt > Date.now()) {
        return key;
      }
    }
    return null;
  }

  revokeApiKey(tenantId: string, keyId: string): void {
    const key = this.apiKeys.get(keyId);
    if (key && key.tenantId === tenantId) {
      key.revoked = true;
    }
  }
}
