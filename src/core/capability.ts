import crypto from 'node:crypto';
import type { CapabilityClaims } from './types.ts';

export class CapabilityManager {
  private readonly signingKey: Buffer;
  private readonly consumedJtis = new Set<string>();
  private readonly revokedJtis = new Set<string>();

  constructor(secret?: string) {
    const raw = secret ?? process.env.TCF_CAPABILITY_SECRET ?? crypto.randomBytes(32).toString('hex');
    this.signingKey = crypto.createHash('sha256').update(raw).digest();
  }

  issue(claims: Omit<CapabilityClaims, 'jti' | 'iat' | 'exp'>, ttlSeconds = 30): string {
    const now = Math.floor(Date.now() / 1000);
    const fullClaims: CapabilityClaims = {
      ...claims,
      jti: crypto.randomUUID(),
      iat: now,
      exp: now + ttlSeconds,
    };
    const payload = Buffer.from(JSON.stringify(fullClaims), 'utf8').toString('base64url');
    const sig = crypto.createHmac('sha256', this.signingKey).update(payload).digest('base64url');
    return `${payload}.${sig}`;
  }

  verifyAndConsume(
    token: string,
    expected: {
      tenantId: string;
      agentId: string;
      userId: string;
      toolName: string;
      argsHash: string;
      policyVersion: number;
    }
  ): { valid: true; claims: CapabilityClaims } | { valid: false; reason: string } {
    const parts = token.split('.');
    if (parts.length !== 2) {
      return { valid: false, reason: 'Malformed capability token' };
    }
    const [payload, sig] = parts;
    const expectedSig = crypto.createHmac('sha256', this.signingKey).update(payload).digest('base64url');
    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return { valid: false, reason: 'Invalid capability signature' };
    }

    let claims: CapabilityClaims;
    try {
      claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as CapabilityClaims;
    } catch {
      return { valid: false, reason: 'Unparseable capability payload' };
    }

    const now = Math.floor(Date.now() / 1000);
    if (claims.exp < now) {
      return { valid: false, reason: 'Capability token expired' };
    }
    if (this.revokedJtis.has(claims.jti)) {
      return { valid: false, reason: 'Capability token revoked' };
    }
    if (this.consumedJtis.has(claims.jti)) {
      return { valid: false, reason: 'Capability token replay detected' };
    }
    if (
      claims.tenantId !== expected.tenantId ||
      claims.agentId !== expected.agentId ||
      claims.userId !== expected.userId ||
      claims.toolName !== expected.toolName ||
      claims.argsHash !== expected.argsHash ||
      claims.policyVersion !== expected.policyVersion
    ) {
      return { valid: false, reason: 'Capability binding mismatch' };
    }

    this.consumedJtis.add(claims.jti);
    return { valid: true, claims };
  }

  revoke(jti: string): void {
    this.revokedJtis.add(jti);
  }
}
