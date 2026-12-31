import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { CapabilityManager } from '../../src/core/capability.ts';
import { PolicyDecisionPoint, type AgentContext } from '../../src/core/pdp.ts';
import { PolicyEnforcementPoint } from '../../src/core/pep.ts';
import { AuthService } from '../../src/auth/service.ts';
import { generateTotpCode } from '../../src/auth/crypto.ts';
import { SecretsManager } from '../../src/secrets/manager.ts';
import { GovernanceService } from '../../src/governance/service.ts';
import { IncidentService } from '../../src/incidents/service.ts';
import { WebhookService } from '../../src/webhooks/service.ts';
import { runPolicySimulation, detectPolicyConflicts } from '../../src/policy/testing.ts';

describe('Tool-Call Firewall Core Unit Tests', () => {
  it('PDP evaluates and PEP executes with valid capability', async () => {
    const caps = new CapabilityManager('test-secret');
    const pdp = new PolicyDecisionPoint(caps);
    const pep = new PolicyEnforcementPoint(caps);
    pep.registerTool('echo', async (args) => ({ ok: true, msg: args.msg }));

    const agent: AgentContext = {
      agentId: 'agent-1',
      tenantId: 'tenant-a',
      status: 'active',
      allowedTools: ['echo'],
      policyVersion: 1,
    };

    const req = {
      requestId: 'req-1',
      tenantId: 'tenant-a',
      agentId: 'agent-1',
      userId: 'user-1',
      toolName: 'echo',
      arguments: { msg: 'hello' },
      policyVersion: 1,
      correlationId: 'corr-1',
      timestamp: new Date().toISOString(),
    };

    const decision = pdp.evaluate(req, agent, []);
    assert.equal(decision.effect, 'ALLOW');
    assert.ok(decision.capabilityToken);

    const exec = await pep.execute(req, decision.capabilityToken!, () => agent);
    assert.equal(exec.state, 'SUCCEEDED');
    assert.deepEqual(exec.result, { ok: true, msg: 'hello' });
  });

  it('blocks idempotency key reuse with different arguments', async () => {
    const caps = new CapabilityManager('idempotency-test-secret');
    const pdp = new PolicyDecisionPoint(caps);
    const pep = new PolicyEnforcementPoint(caps);

    let executionCount = 0;

    pep.registerTool('echo', async (args) => {
      executionCount++;
      return { msg: args.msg };
    });

    const agent: AgentContext = {
      agentId: 'agent-idem',
      tenantId: 'tenant-idem',
      status: 'active',
      allowedTools: ['echo'],
      policyVersion: 1,
    };

    const request = {
      requestId: 'idem-req-1',
      idempotencyKey: 'payment-operation-001',
      tenantId: 'tenant-idem',
      agentId: 'agent-idem',
      userId: 'user-idem',
      toolName: 'echo',
      arguments: { msg: 'original' },
      policyVersion: 1,
      correlationId: 'idem-corr-1',
      timestamp: new Date().toISOString(),
    };

    const decision = pdp.evaluate(request, agent, []);
    assert.equal(decision.effect, 'ALLOW');
    assert.ok(decision.capabilityToken);

    const first = await pep.execute(
      request,
      decision.capabilityToken!,
      () => agent
    );

    assert.equal(first.state, 'SUCCEEDED');
    assert.equal(executionCount, 1);

    const modifiedRequest = {
      ...request,
      requestId: 'idem-req-2',
      arguments: { msg: 'modified' },
    };

    await assert.rejects(
      pep.execute(modifiedRequest, 'unused-token', () => agent),
      /Idempotency key reused with different execution request/
    );

    assert.equal(executionCount, 1);
  });

  it('Auth supports registration, MFA, login, and refresh token rotation', async () => {
    const auth = new AuthService();
    const { userId, verificationToken } = await auth.register('sec@example.com', 'StrongPass!123', 'tenant-a');
    assert.equal(await auth.verifyEmail('sec@example.com', verificationToken), true);

    const mfa = await auth.enableMfa(userId);
    const code = generateTotpCode(mfa.secret);
    const session = await auth.login('sec@example.com', 'StrongPass!123', '10.0.0.1', code);
    assert.ok(session.refreshToken);

    const rotated = await auth.rotateRefreshToken(session.sessionId, session.refreshToken);
    assert.notEqual(rotated.refreshToken, session.refreshToken);

    // Reusing old refresh token must fail and revoke session
    await assert.rejects(() => auth.rotateRefreshToken(session.sessionId, session.refreshToken));
  });

  it('SecretsManager envelope-encrypts, masks, rotates, and revokes secrets', () => {
    const sm = new SecretsManager();
    const stored = sm.storeSecret('tenant-a', 'OPENAI_KEY', 'demo-secret-val-1');
    assert.equal(stored.maskedPreview, 'dem****al-1');
    assert.equal(sm.resolveSecretForExecution('tenant-a', stored.id), 'demo-secret-val-1');

    sm.rotateSecret('tenant-a', stored.id, 'demo-secret-val-2');
    assert.equal(sm.resolveSecretForExecution('tenant-a', stored.id), 'demo-secret-val-2');

    sm.revokeSecret('tenant-a', stored.id);
    assert.throws(() => sm.resolveSecretForExecution('tenant-a', stored.id));
  });

  it('Governance enforces quotas and records redacted audit logs', () => {
    const gov = new GovernanceService();
    gov.setTenantPlan('tenant-a', 'free');
    const q = gov.consumeToolCallQuota('tenant-a');
    assert.equal(q.allowed, true);
    assert.equal(q.limit, 1000);

    const audit = gov.recordAudit({
      tenantId: 'tenant-a',
      correlationId: 'c1',
      actorId: 'agent-1',
      action: 'tool.call',
      resource: 'echo',
      outcome: 'ALLOW',
      details: { apiKey: 'secret-value', safe: 'ok' },
    });
    assert.equal(audit.details.apiKey, '[REDACTED]');
    assert.equal(audit.details.safe, 'ok');
  });

  it('Incidents, Webhooks, and Policy Simulation work as expected', () => {
    const incSvc = new IncidentService();
    const inc = incSvc.create('tenant-a', 'Blocked SSRF', 'data_exfiltration', 'HIGH');
    assert.equal(inc.status, 'OPEN');

    const wh = new WebhookService();
    const sub = wh.register('tenant-a', 'https://example.com/hook', ['tool.call.blocked']);
    const deliveries = wh.dispatch('tenant-a', 'tool.call.blocked', { secret: 'hide-me', tool: 'http.get' });
    assert.equal(deliveries.length, 1);
    assert.ok(sub.secret.length > 10);

    const agent: AgentContext = {
      agentId: 'a1',
      tenantId: 't1',
      status: 'active',
      allowedTools: ['fs.read'],
      policyVersion: 1,
    };
    const sim = runPolicySimulation(agent, [], [
      {
        name: 'Allow fs.read',
        request: {
          requestId: 'r1',
          tenantId: 't1',
          agentId: 'a1',
          userId: 'u1',
          toolName: 'fs.read',
          arguments: { path: 'notes.txt' },
          policyVersion: 1,
          correlationId: 'c1',
          timestamp: new Date().toISOString(),
        },
        expectedEffect: 'ALLOW',
      },
    ]);
    assert.equal(sim.passed, 1);
    assert.equal(detectPolicyConflicts([]).length, 0);
  });
});
