import type { ExecutionRecord, ExecutionState } from './types.ts';

const ALLOWED_TRANSITIONS: Record<ExecutionState, ExecutionState[]> = {
  CREATED: ['VALIDATING', 'CANCELLED', 'EXPIRED'],
  VALIDATING: ['AUTHORIZED', 'WAITING_FOR_APPROVAL', 'BLOCKED', 'FAILED', 'CANCELLED'],
  AUTHORIZED: ['QUEUED', 'RUNNING', 'EXPIRED', 'CANCELLED'],
  WAITING_FOR_APPROVAL: ['AUTHORIZED', 'REJECTED', 'EXPIRED', 'CANCELLED'],
  QUEUED: ['RUNNING', 'CANCELLED', 'EXPIRED', 'FAILED'],
  RUNNING: ['SUCCEEDED', 'FAILED', 'BLOCKED', 'CANCELLED'],
  SUCCEEDED: [],
  BLOCKED: [],
  REJECTED: [],
  FAILED: [],
  CANCELLED: [],
  EXPIRED: [],
};

export function canTransition(from: ExecutionState, to: ExecutionState): boolean {
  return ALLOWED_TRANSITIONS[from]?.includes(to) ?? false;
}

export function transitionExecution(
  record: ExecutionRecord,
  to: ExecutionState,
  reason?: string
): ExecutionRecord {
  if (!canTransition(record.state, to)) {
    throw new Error(`Invalid execution state transition: ${record.state} -> ${to}`);
  }
  const now = new Date().toISOString();
  record.history.push({ from: record.state, to, at: now, reason });
  record.state = to;
  record.updatedAt = now;
  return record;
}
