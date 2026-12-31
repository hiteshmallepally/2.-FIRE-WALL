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

      const reg = await fetch(`${base}/v1/auth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'contract@example.com', password: 'StrongPassword!123', tenantId: 'contract-org' }),
      }).then((r) => r.json());
      await app.auth.verifyEmail('contract@example.com', reg.verificationToken);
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

      // MCP HTTP runtime validation tests
      const invalidMcpRequests = [
        { jsonrpc: '1.0', id: 1, method: 'tools/list' },
        { jsonrpc: '2.0', method: 'tools/list' },
        { jsonrpc: '2.0', id: 1, method: 'unsupported/method' },
        {
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: '   ', arguments: {} },
        },
        {
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'echo', arguments: [] },
        },
      ];

      for (const rpc of invalidMcpRequests) {
        const response = await fetch(`${base}/v1/mcp`, {
          method: 'POST',
          headers: authHeaders,
          body: JSON.stringify({ agentId, rpc }),
        });

        assert.equal(
          response.status,
          400,
          `Expected malformed MCP request to return 400: ${JSON.stringify(rpc)}`
        );
      }

      // Missing RPC request
      const missingRpcRes = await fetch(`${base}/v1/mcp`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ agentId }),
      });

      assert.equal(missingRpcRes.status, 400);

            // Valid MCP tools/list request
      const mcpListRes = await fetch(`${base}/v1/mcp`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          agentId,
          rpc: {
            jsonrpc: '2.0',
            id: 10,
            method: 'tools/list',
          },
        }),
      });

      assert.equal(mcpListRes.status, 200);

      const mcpList = await mcpListRes.json();
      assert.equal(mcpList.jsonrpc, '2.0');
      assert.equal(mcpList.id, 10);
      assert.deepEqual(
        mcpList.result.tools.map((tool: { name: string }) => tool.name),
        ['echo']
      );

      // Valid MCP tools/call request
      const mcpCallRes = await fetch(`${base}/v1/mcp`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          agentId,
          rpc: {
            jsonrpc: '2.0',
            id: 11,
            method: 'tools/call',
            params: {
              name: 'echo',
              arguments: { msg: 'mcp-contract' },
            },
          },
        }),
      });

      assert.equal(mcpCallRes.status, 200);

      const mcpCall = await mcpCallRes.json();
      assert.equal(mcpCall.jsonrpc, '2.0');
      assert.equal(mcpCall.id, 11);
      assert.equal(mcpCall.result.state, 'SUCCEEDED');
      assert.deepEqual(
        mcpCall.result.content,
        { echoed: { msg: 'mcp-contract' } }
      );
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
