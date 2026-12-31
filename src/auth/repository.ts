
export interface UserRecord {
  id: string;
  tenantId: string;
  email: string;
  passwordHash: string;
  role: 'owner' | 'admin' | 'analyst' | 'developer';
  emailVerified: boolean;
  verificationTokenHash?: string;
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
  role: string;
  refreshTokenHash: string;
  accessTokenHash: string;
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

export interface AuthRepository {
  createTenantAndUser(tenantId: string, user: UserRecord): Promise<void>;

  findUserByEmail(email: string): Promise<UserRecord | null>;

  findUserById(userId: string): Promise<UserRecord | null>;

  updateUser(user: UserRecord): Promise<void>;

  createSession(session: SessionRecord): Promise<void>;

  findSessionByAccessTokenHash(
    accessTokenHash: string
  ): Promise<SessionRecord | null>;

  rotateRefreshTokenAtomic(
    sessionId: string,
    expectedRefreshHash: string,
    newRefreshHash: string,
    newAccessHash: string
  ): Promise<'OK' | 'INVALID' | 'REPLAY_REVOKED'>;

  revokeSession(sessionId: string): Promise<void>;

  createApiKey(key: ApiKeyRecord): Promise<void>;

  findApiKeyByHash(keyHash: string): Promise<ApiKeyRecord | null>;

  revokeApiKey(tenantId: string, keyId: string): Promise<void>;

  consumeLoginAttempt(
    ip: string,
    now: number,
    limit: number,
    windowMs: number
  ): Promise<boolean>;
}
