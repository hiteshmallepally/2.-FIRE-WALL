import crypto from 'node:crypto';
import type { PolicyDecisionPoint, AgentContext } from '../core/pdp.ts';
import type { PolicyEnforcementPoint } from '../core/pep.ts';
import type { PolicyRule } from '../core/types.ts';

export interface McpToolCallParams {
  name: string;
  arguments?: Record<string, unknown>;
}

export interface McpJsonRpcRequest {
  jsonrpc: '2.0';
  id: string | number;
  method: 'tools/list' | 'tools/call';
  params?: McpToolCallParams;
}

export class McpFirewallGateway {
  private readonly pdp: PolicyDecisionPoint;
  private readonly pep: PolicyEnforcementPoint;

  constructor(pdp: PolicyDecisionPoint, pep: PolicyEnforcementPoint) {
    this.pdp = pdp;
    this.pep = pep;
  }

  async handleRequest(
    rpc: McpJsonRpcRequest,
    context: { tenantId: string; agent: AgentContext; userId: string; rules: PolicyRule[]; allowedWorkspaceRoot?: string }
  ): Promise<Record<string, unknown>> {
   if (rpc.method === 'tools/list') {
  const registeredTools = this.pep.getRegisteredToolNames();

  const availableTools = registeredTools
    .filter((name) => this.pdp.isToolAllowed(context.agent, name))
    .map((name) => ({ name }));

  return {
    jsonrpc: '2.0',
    id: rpc.id,
    result: {
      tools: availableTools,
    },
  };
}
    if (rpc.method === 'tools/call' && rpc.params) {
      const toolReq = {
        requestId: crypto.randomUUID(),
        tenantId: context.tenantId,
        agentId: context.agent.agentId,
        userId: context.userId,
        toolName: rpc.params.name,
        arguments: rpc.params.arguments ?? {},
        policyVersion: context.agent.policyVersion,
        correlationId: crypto.randomUUID(),
        timestamp: new Date().toISOString(),
      };

      const decision = this.pdp.evaluate(toolReq, context.agent, context.rules, true);
      if (decision.effect !== 'ALLOW' || !decision.capabilityToken) {
        return {
          jsonrpc: '2.0',
          id: rpc.id,
          error: {
            code: -32003,
            message: `MCP tool call ${decision.effect}: ${decision.reasons.join('; ')}`,
            data: { decisionId: decision.decisionId, effect: decision.effect, riskLevel: decision.riskLevel },
          },
        };
      }

      const exec = await this.pep.execute(
        toolReq,
        decision.capabilityToken,
        () => context.agent,
        { allowedWorkspaceRoot: context.allowedWorkspaceRoot }
      );

      return {
        jsonrpc: '2.0',
        id: rpc.id,
        result: {
          executionId: exec.executionId,
          state: exec.state,
          content: exec.result ?? exec.error,
        },
      };
    }

    return {
      jsonrpc: '2.0',
      id: rpc.id,
      error: { code: -32601, message: 'Method not found' },
    };
  }
}
