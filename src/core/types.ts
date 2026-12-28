export type ExecutionState =
  | 'CREATED'
  | 'VALIDATING'
  | 'AUTHORIZED'
  | 'WAITING_FOR_APPROVAL'
  | 'QUEUED'
  | 'RUNNING'
  | 'SUCCEEDED'
  | 'BLOCKED'
  | 'REJECTED'
  | 'FAILED'
  | 'CANCELLED'
  | 'EXPIRED';

export type DecisionEffect = 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';

export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface PolicyRule {
  id: string;
  tenantId: string;
  name: string;
  description?: string;
  effect: DecisionEffect;
  toolPattern: string; // e.g. "fs.*", "http.get", "*"
  argConditions?: Record<string, unknown>;
  riskScore: number;
  priority: number;
  enabled: boolean;
  version: number;
}

export interface ToolCallRequest {
  requestId: string;
  idempotencyKey?: string;
  tenantId: string;
  agentId: string;
  userId: string;
  toolName: string;
  arguments: Record<string, unknown>;
  policyVersion: number;
  correlationId: string;
  timestamp: string;
}

export interface EvaluationDecision {
  decisionId: string;
  effect: DecisionEffect;
  riskLevel: RiskLevel;
  riskScore: number;
  reasons: string[];
  matchedRuleIds: string[];
  policyVersion: number;
  normalizedArgsHash: string;
  capabilityToken?: string;
  evaluatedAt: string;
}

export interface CapabilityClaims {
  jti: string;
  tenantId: string;
  agentId: string;
  userId: string;
  toolName: string;
  argsHash: string;
  policyVersion: number;
  iat: number;
  exp: number;
}

export interface ExecutionRecord {
  executionId: string;
  requestId: string;
  idempotencyKey?: string;
  tenantId: string;
  agentId: string;
  userId: string;
  toolName: string;
  argsHash: string;
  state: ExecutionState;
  history: Array<{ from: ExecutionState | null; to: ExecutionState; at: string; reason?: string }>;
  decisionId?: string;
  result?: unknown;
  error?: string;
  createdAt: string;
  updatedAt: string;
}
