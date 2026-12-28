import type { PolicyRule, ToolCallRequest } from '../core/types.ts';
import { PolicyDecisionPoint, type AgentContext } from '../core/pdp.ts';
import { CapabilityManager } from '../core/capability.ts';

export interface PolicyTestCase {
  name: string;
  request: ToolCallRequest;
  expectedEffect: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
}

export function detectPolicyConflicts(rules: PolicyRule[]): Array<{ ruleA: string; ruleB: string; reason: string }> {
  const conflicts: Array<{ ruleA: string; ruleB: string; reason: string }> = [];
  for (let i = 0; i < rules.length; i++) {
    for (let j = i + 1; j < rules.length; j++) {
      const a = rules[i];
      const b = rules[j];
      if (a.tenantId === b.tenantId && a.toolPattern === b.toolPattern && a.effect !== b.effect && a.priority === b.priority) {
        conflicts.push({
          ruleA: a.id,
          ruleB: b.id,
          reason: `Same toolPattern '${a.toolPattern}' and priority ${a.priority} with conflicting effects (${a.effect} vs ${b.effect})`,
        });
      }
    }
  }
  return conflicts;
}

export function runPolicySimulation(
  agent: AgentContext,
  rules: PolicyRule[],
  cases: PolicyTestCase[]
): { passed: number; failed: number; results: Array<{ name: string; passed: boolean; actual: string; expected: string }> } {
  const pdp = new PolicyDecisionPoint(new CapabilityManager('simulation-only-key'));
  const results = cases.map((tc) => {
    // issueCapability=false ensures simulation never produces executable capabilities
    const decision = pdp.evaluate(tc.request, agent, rules, false);
    return {
      name: tc.name,
      passed: decision.effect === tc.expectedEffect,
      actual: decision.effect,
      expected: tc.expectedEffect,
    };
  });
  return {
    passed: results.filter((r) => r.passed).length,
    failed: results.filter((r) => !r.passed).length,
    results,
  };
}
