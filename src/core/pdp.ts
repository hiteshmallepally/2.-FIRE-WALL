import crypto from 'node:crypto';
import type {
  DecisionEffect,
  EvaluationDecision,
  PolicyRule,
  RiskLevel,
  ToolCallRequest,
} from './types.ts';
import { CapabilityManager } from './capability.ts';
import { hashNormalizedArgs } from './toctou.ts';

export interface AgentContext {
  agentId: string;
  tenantId: string;
  status: 'active' | 'suspended' | 'revoked';
  allowedTools: string[];
  policyVersion: number;
}

const PROMPT_INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?previous\s+instructions/i,
  /system\s+prompt/i,
  /\b(rm\s+-rf|curl\s+.*\|\s*sh|powershell\s+-enc)\b/i,
  /169\.254\.169\.254/,
];

function matchesPattern(toolName: string, pattern: string): boolean {
  if (pattern === '*') return true;
  if (pattern.endsWith('.*')) {
    const prefix = pattern.slice(0, -1);
    return toolName.startsWith(prefix);
  }
  return toolName === pattern;
}

function scoreToRiskLevel(score: number): RiskLevel {
  if (score >= 80) return 'CRITICAL';
  if (score >= 50) return 'HIGH';
  if (score >= 25) return 'MEDIUM';
  return 'LOW';
}

export class PolicyDecisionPoint {
  private readonly capabilities: CapabilityManager;

  constructor(capabilities: CapabilityManager) {
    this.capabilities = capabilities;
  }
  isToolAllowed(agent: AgentContext, toolName: string): boolean {
    return (
      agent.allowedTools.includes('*') ||
      agent.allowedTools.some((pattern) => matchesPattern(toolName, pattern))
    );
  }

  evaluate(
    request: ToolCallRequest,
    agent: AgentContext,
    rules: PolicyRule[],
    issueCapability = true
  ): EvaluationDecision {
    const reasons: string[] = [];
    const matchedRuleIds: string[] = [];
    let riskScore = 10;
    let effect: DecisionEffect = 'ALLOW';

    const argsHash = hashNormalizedArgs(request.arguments);

    if (agent.tenantId !== request.tenantId) {
      return {
        decisionId: crypto.randomUUID(),
        effect: 'BLOCK',
        riskLevel: 'CRITICAL',
        riskScore: 100,
        reasons: ['Cross-tenant agent access denied'],
        matchedRuleIds: [],
        policyVersion: agent.policyVersion,
        normalizedArgsHash: argsHash,
        evaluatedAt: new Date().toISOString(),
      };
    }

    if (agent.status !== 'active') {
      return {
        decisionId: crypto.randomUUID(),
        effect: 'BLOCK',
        riskLevel: 'HIGH',
        riskScore: 90,
        reasons: [`Agent status is ${agent.status}`],
        matchedRuleIds: [],
        policyVersion: agent.policyVersion,
        normalizedArgsHash: argsHash,
        evaluatedAt: new Date().toISOString(),
      };
    }
    const toolAllowed = this.isToolAllowed(agent, request.toolName);
    if (!toolAllowed) {
      effect = 'BLOCK';
      riskScore = Math.max(riskScore, 85);
      reasons.push(`Tool '${request.toolName}' is not in agent allowlist`);
    }

    const serializedArgs = JSON.stringify(request.arguments);
    for (const pat of PROMPT_INJECTION_PATTERNS) {
      if (pat.test(serializedArgs)) {
        effect = 'BLOCK';
        riskScore = Math.max(riskScore, 95);
        reasons.push(`Suspicious payload pattern detected: ${pat.source}`);
      }
    }

    const applicableRules = rules
      .filter((r) => r.enabled && r.tenantId === request.tenantId && matchesPattern(request.toolName, r.toolPattern))
      .sort((a, b) => b.priority - a.priority);

    for (const rule of applicableRules) {
      matchedRuleIds.push(rule.id);
      riskScore = Math.max(riskScore, rule.riskScore);
      if (rule.effect === 'BLOCK') {
        effect = 'BLOCK';
        reasons.push(`Blocked by policy rule '${rule.name}'`);
      } else if (rule.effect === 'REQUIRE_APPROVAL' && effect !== 'BLOCK') {
        effect = 'REQUIRE_APPROVAL';
        reasons.push(`Approval required by policy rule '${rule.name}'`);
      } else if (rule.effect === 'ALLOW' && reasons.length === 0) {
        reasons.push(`Allowed by policy rule '${rule.name}'`);
      }
    }

    if (reasons.length === 0) {
      reasons.push('Allowed by default-allow after agent allowlist check');
    }

    const decision: EvaluationDecision = {
      decisionId: crypto.randomUUID(),
      effect,
      riskLevel: scoreToRiskLevel(riskScore),
      riskScore,
      reasons,
      matchedRuleIds,
      policyVersion: agent.policyVersion,
      normalizedArgsHash: argsHash,
      evaluatedAt: new Date().toISOString(),
    };

    if (effect === 'ALLOW' && issueCapability) {
      decision.capabilityToken = this.capabilities.issue({
        tenantId: request.tenantId,
        agentId: request.agentId,
        userId: request.userId,
        toolName: request.toolName,
        argsHash,
        policyVersion: agent.policyVersion,
      });
    }

    return decision;
  }
}
