
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { CapabilityManager } from '../../src/core/capability.ts';
import {
  PolicyDecisionPoint,
  type AgentContext,
} from '../../src/core/pdp.ts';
import { PolicyEnforcementPoint } from '../../src/core/pep.ts';
import { McpFirewallGateway } from '../../src/mcp/gateway.ts';

function createGateway(
  registeredTools: string[],
  allowedTools: string[],
) {
  const capabilities = new CapabilityManager('mcp-test-secret');
  const pdp = new PolicyDecisionPoint(capabilities);
  const pep = new PolicyEnforcementPoint(capabilities);

  for (const name of registeredTools) {
    pep.registerTool(name, async () => ({ success: true }));
  }

  const gateway = new McpFirewallGateway(pdp, pep);

  const agent: AgentContext = {
    agentId: 'mcp-agent-1',
    tenantId: 'mcp-tenant-1',
    status: 'active',
    allowedTools,
    policyVersion: 1,
  };

  const context = {
    tenantId: 'mcp-tenant-1',
    agent,
    userId: 'mcp-user-1',
    rules: [],
  };

  return { gateway, context };
}

async function getListedToolNames(
  gateway: McpFirewallGateway,
  context: ReturnType<typeof createGateway>['context'],
): Promise<string[]> {
  const response = await gateway.handleRequest(
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/list',
    },
    context,
  );

  const result = response.result as {
    tools: Array<{ name: string }>;
  };

  return result.tools.map((tool) => tool.name);
}

describe('MCP Gateway Tool Discovery Tests', () => {
  it('lists only registered tools', async () => {
    const { gateway, context } = createGateway(
      ['echo', 'search'],
      ['echo', 'search', 'ghost'],
    );

    const names = await getListedToolNames(gateway, context);

    assert.deepEqual(names, ['echo', 'search']);
  });

  it('hides tools not allowed by the agent', async () => {
    const { gateway, context } = createGateway(
      ['echo', 'delete'],
      ['echo'],
    );

    const names = await getListedToolNames(gateway, context);

    assert.deepEqual(names, ['echo']);
    assert.equal(names.includes('delete'), false);
  });

  it('lists all registered tools when wildcard permission is enabled', async () => {
    const { gateway, context } = createGateway(
      ['echo', 'search', 'calculate'],
      ['*'],
    );

    const names = await getListedToolNames(gateway, context);

    assert.deepEqual(names, ['calculate', 'echo', 'search']);
  });

  it('never exposes an unregistered tool even when it is allowlisted', async () => {
    const { gateway, context } = createGateway(
      ['echo'],
      ['echo', 'admin.delete', '*'],
    );

    const names = await getListedToolNames(gateway, context);

    assert.deepEqual(names, ['echo']);
    assert.equal(names.includes('admin.delete'), false);
  });
});
