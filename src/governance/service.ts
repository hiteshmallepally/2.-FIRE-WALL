import crypto from 'node:crypto';
import { redactSensitive } from '../observability/logger.ts';

export type PlanTier = 'free' | 'pro' | 'org';

export interface PlanLimits {
  monthlyToolCalls: number;
  maxAgents: number;
  maxConcurrentExecutions: number;
  auditRetentionDays: number;
}


export interface ToolCallQuotaResult {
  allowed: boolean;
  used: number;
  limit: number;
}

export interface ToolCallQuotaService {
  consumeToolCallQuota(
    tenantId: string
  ): ToolCallQuotaResult | Promise<ToolCallQuotaResult>;
}
export const PLAN_CATALOG: Record<PlanTier, PlanLimits> = {
  free: { monthlyToolCalls: 1_000, maxAgents: 3, maxConcurrentExecutions: 2, auditRetentionDays: 7 },
  pro: { monthlyToolCalls: 50_000, maxAgents: 25, maxConcurrentExecutions: 20, auditRetentionDays: 90 },
  org: { monthlyToolCalls: 500_000, maxAgents: 250, maxConcurrentExecutions: 100, auditRetentionDays: 365 },
};

export interface ApprovalRequest {
  approvalId: string;
  tenantId: string;
  agentId: string;
  toolName: string;
  argsHash: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED';
  reviewedBy?: string;
  createdAt: string;
  reviewedAt?: string;
}

export interface AuditEvent {
  auditId: string;
  tenantId: string;
  correlationId: string;
  actorId: string;
  action: string;
  resource: string;
  outcome: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'INFO';
  details: Record<string, unknown>;
  timestamp: string;
}

export class GovernanceService {
  private readonly tenantPlans = new Map<string, PlanTier>();
  private readonly monthlyUsage = new Map<string, number>();
  private readonly approvals = new Map<string, ApprovalRequest>();
  private readonly auditLogs: AuditEvent[] = [];

  setTenantPlan(tenantId: string, plan: PlanTier): void {
    this.tenantPlans.set(tenantId, plan);
  }

  getTenantLimits(tenantId: string): PlanLimits {
    return PLAN_CATALOG[this.tenantPlans.get(tenantId) ?? 'free'];
  }

  consumeToolCallQuota(tenantId: string): { allowed: boolean; used: number; limit: number } {
    const limit = this.getTenantLimits(tenantId).monthlyToolCalls;
    const used = (this.monthlyUsage.get(tenantId) ?? 0) + 1;
    if (used > limit) {
      return { allowed: false, used: used - 1, limit };
    }
    this.monthlyUsage.set(tenantId, used);
    return { allowed: true, used, limit };
  }

  createApproval(tenantId: string, agentId: string, toolName: string, argsHash: string): ApprovalRequest {
    const req: ApprovalRequest = {
      approvalId: crypto.randomUUID(),
      tenantId,
      agentId,
      toolName,
      argsHash,
      status: 'PENDING',
      createdAt: new Date().toISOString(),
    };
    this.approvals.set(req.approvalId, req);
    return req;
  }

  resolveApproval(
    tenantId: string,
    approvalId: string,
    decision: 'APPROVED' | 'REJECTED',
    reviewerId: string
  ): ApprovalRequest {
    const req = this.approvals.get(approvalId);
    if (!req || req.tenantId !== tenantId) {
      throw new Error('Approval request not found for tenant');
    }
    if (req.status !== 'PENDING') {
      throw new Error('Approval request already resolved');
    }
    req.status = decision;
    req.reviewedBy = reviewerId;
    req.reviewedAt = new Date().toISOString();
    return req;
  }

  recordAudit(event: Omit<AuditEvent, 'auditId' | 'timestamp'>): AuditEvent {
    const full: AuditEvent = {
      ...event,
      details: redactSensitive(event.details),
      auditId: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
    };
    this.auditLogs.push(full);
    return full;
  }

  listAudit(tenantId: string, limit = 100): AuditEvent[] {
    return this.auditLogs.filter((e) => e.tenantId === tenantId).slice(-limit);
  }
}
