import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ToolCallFirewallApp } from '../../src/api/server.ts';
import { SecretsManager } from '../../src/secrets/manager.ts';

describe('P0 Security Remediation Regression Tests', () => {
  it('rejects unauthenticated requests to protected /v1/* endpoints with 401', async () => {
    const app = new ToolCallFirewallApp();
    const server = app.createHttpServer();
    await new Promise<void>((resolve) => server.listen(0, resolve));
    const port = (server.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      const r1 = await fetch(`${base}/v1/agents`, { method: 'POST', body: '{}' });
      assert.equal(r1.status, 401);
      const r2 = await fetch(`${base}/v1/policies`, { method: 'POST', body: '{}' });
      assert.equal(r2.status, 401);
      const r3 = await fetch(`${base}/v1/firewall/evaluate`, { method: 'POST', body: '{}' });
      assert.equal(r3.status, 401);
      const r4 = await fetch(`${base}/v1/audit`);
      assert.equal(r4.status, 401);
      const r5 = await fetch(`${base}/v1/policies`);
      assert.equal(r5.status, 401);
      const r6 = await fetch(`${base}/v1/mcp`, { method: 'POST', body: '{}' });
      assert.equal(r6.status, 401);
      const r7 = await fetch(`${base}/v1/approvals/resolve`, { method: 'POST', body: '{}' });
      assert.equal(r7.status, 401);
    } finally {
      server.close();
    }
  });

  it('enforces tenant isolation on agents, policies, evaluation, and MCP', async () => {
    const app = new ToolCallFirewallApp();
    const server = app.createHttpServer();
    await new Promise<void>((resolve) => server.listen(0, resolve));
    const port = (server.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      const regA = await fetch(`${base}/v1/auth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'a@example.com', password: 'StrongPassword!123' }),
      }).then((r) => r.json());
      await app.auth.verifyEmail('a@example.com', regA.verificationToken);
      const loginA = await fetch(`${base}/v1/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'a@example.com', password: 'StrongPassword!123' }),
      }).then((r) => r.json());

      const regB = await fetch(`${base}/v1/auth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'b@example.com', password: 'StrongPassword!123' }),
      }).then((r) => r.json());
      await app.auth.verifyEmail('b@example.com', regB.verificationToken);
      const loginB = await fetch(`${base}/v1/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'b@example.com', password: 'StrongPassword!123' }),
      }).then((r) => r.json());

      const headersA = { 'content-type': 'application/json', authorization: `Bearer ${loginA.accessToken}` };
      const headersB = { 'content-type': 'application/json', authorization: `Bearer ${loginB.accessToken}` };

      // Tenant B registers an agent
      const agentBId = `agent-b-${crypto.randomUUID().slice(0, 8)}`;
      await fetch(`${base}/v1/agents`, {
        method: 'POST',
        headers: headersB,
        body: JSON.stringify({ agentId: agentBId, allowedTools: ['echo'] }),
      });

      // Tenant A tries to evaluate Tenant B's agent -> 404
      const evalCross = await fetch(`${base}/v1/firewall/evaluate`, {
        method: 'POST',
        headers: headersA,
        body: JSON.stringify({
          requestId: 'r1',
          tenantId: loginB.tenantId,
          agentId: agentBId,
          userId: 'spoofed',
          toolName: 'echo',
          arguments: { msg: 'hi' },
          policyVersion: 1,
          correlationId: 'c1',
        }),
      });
      assert.equal(evalCross.status, 404);

      // Tenant A creates a policy attempting to set body.tenantId = Tenant B -> forced to Tenant A
      const pol = await fetch(`${base}/v1/policies`, {
        method: 'POST',
        headers: headersA,
        body: JSON.stringify({ tenantId: loginB.tenantId, name: 'Test', toolPattern: 'echo', effect: 'ALLOW' }),
      }).then((r) => r.json());
      assert.equal(pol.tenantId, loginA.tenantId);

      // Tenant B can reach /v1/mcp with its own agent
      const mcpRes = await fetch(`${base}/v1/mcp`, {
        method: 'POST',
        headers: headersB,
        body: JSON.stringify({
          tenantId: loginA.tenantId, // spoofed
          agentId: agentBId,
          rpc: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'echo', arguments: { msg: 'ok' } } },
        }),
      }).then((r) => r.json());
      assert.equal(mcpRes.result.state, 'SUCCEEDED');
    } finally {
      server.close();
    }
  });

  it('refuses to start SecretsManager in production without TCF_MASTER_KEY', () => {
    const prevEnv = process.env.NODE_ENV;
    const prevKey = process.env.TCF_MASTER_KEY;
    process.env.NODE_ENV = 'production';
    delete process.env.TCF_MASTER_KEY;
    try {
      assert.throws(() => new SecretsManager());
    } finally {
      process.env.NODE_ENV = prevEnv;
      if (prevKey !== undefined) process.env.TCF_MASTER_KEY = prevKey;
    }
  });
});
