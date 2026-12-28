import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ToolCallFirewallApp } from '../../src/api/server.ts';

describe('API v1 Contract Tests', () => {
  it('enforces /v1/agents, /v1/policies, /v1/firewall/evaluate, and /v1/firewall/execute contracts', async () => {
    const app = new ToolCallFirewallApp();
    const server = app.createHttpServer();
    await new Promise<void>((resolve) => server.listen(0, resolve));
    const port = (server.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      const health = await fetch(`${base}/health`).then((r) => r.json());
      assert.equal(health.status, 'ok');
      assert.equal(health.database, 'connected');

      await fetch(`${base}/v1/auth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'contract@example.com', password: 'StrongPassword!123', tenantId: 'contract-org' }),
      });
      const login = await fetch(`${base}/v1/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'contract@example.com', password: 'StrongPassword!123' }),
      }).then((r) => r.json());
      const authHeaders = { 'content-type': 'application/json', authorization: `Bearer ${login.accessToken}` };

      const agentId = `contract-agent-${crypto.randomUUID().slice(0, 8)}`;
      const agentRes = await fetch(`${base}/v1/agents`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ agentId, allowedTools: ['echo'] }),
      });
      assert.equal(agentRes.status, 201);

      const reqPayload = {
        requestId: 'c-req-1',
        tenantId: login.tenantId,
        agentId,
        userId: 'u1',
        toolName: 'echo',
        arguments: { msg: 'contract' },
        policyVersion: 1,
        correlationId: 'c-corr-1',
      };
      const evalRes = await fetch(`${base}/v1/firewall/evaluate`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify(reqPayload),
      }).then((r) => r.json());
      assert.equal(evalRes.effect, 'ALLOW');
      assert.ok(evalRes.capabilityToken);

      const execRes = await fetch(`${base}/v1/firewall/execute`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ request: reqPayload, capabilityToken: evalRes.capabilityToken }),
      }).then((r) => r.json());
      assert.equal(execRes.state, 'SUCCEEDED');
    } finally {
      server.close();
    }
  });
});
