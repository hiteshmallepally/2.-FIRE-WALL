import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { redactSensitive } from '../../src/observability/logger.ts';
import { SecretsManager } from '../../src/secrets/manager.ts';

describe('Privacy & Data Governance Tests', () => {
  it('redacts nested sensitive fields before logging or audit persistence', () => {
    const out = redactSensitive({
      user: 'alice',
      nested: { password: 'p1', apiKey: 'k1', capabilityToken: 't1', safe: 'ok' },
    });
    assert.equal(out.nested.password, '[REDACTED]');
    assert.equal(out.nested.apiKey, '[REDACTED]');
    assert.equal(out.nested.capabilityToken, '[REDACTED]');
    assert.equal(out.nested.safe, 'ok');
  });

  it('enforces cross-tenant secret isolation and revocation', () => {
    const sm = new SecretsManager();
    const s = sm.storeSecret('tenant-a', 'DB_PASS', 'super-secret-value');
    assert.throws(() => sm.resolveSecretForExecution('tenant-b', s.id));
    sm.revokeSecret('tenant-a', s.id);
    assert.throws(() => sm.resolveSecretForExecution('tenant-a', s.id));
  });
});
