import crypto from 'node:crypto';

export type IncidentSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type IncidentStatus = 'OPEN' | 'INVESTIGATING' | 'CONTAINED' | 'RESOLVED';
export type IncidentCategory =
  | 'prompt_injection'
  | 'unauthorized_tool_access'
  | 'data_exfiltration'
  | 'suspicious_mcp_server'
  | 'credential_exposure'
  | 'policy_violation'
  | 'repeated_blocked_actions'
  | 'abnormal_tool_call_sequences';

export interface SecurityIncident {
  id: string;
  tenantId: string;
  title: string;
  category: IncidentCategory;
  severity: IncidentSeverity;
  status: IncidentStatus;
  assignedAnalyst?: string;
  relatedEventIds: string[];
  notes: Array<{ author: string; text: string; at: string }>;
  resolution?: string;
  createdAt: string;
  updatedAt: string;
}

export class IncidentService {
  private readonly incidents = new Map<string, SecurityIncident>();

  create(
    tenantId: string,
    title: string,
    category: IncidentCategory,
    severity: IncidentSeverity,
    relatedEventIds: string[] = []
  ): SecurityIncident {
    const now = new Date().toISOString();
    const incident: SecurityIncident = {
      id: crypto.randomUUID(),
      tenantId,
      title,
      category,
      severity,
      status: 'OPEN',
      relatedEventIds,
      notes: [],
      createdAt: now,
      updatedAt: now,
    };
    this.incidents.set(incident.id, incident);
    return incident;
  }

  addNote(tenantId: string, incidentId: string, author: string, text: string): SecurityIncident {
    const inc = this.incidents.get(incidentId);
    if (!inc || inc.tenantId !== tenantId) throw new Error('Incident not found');
    inc.notes.push({ author, text, at: new Date().toISOString() });
    inc.updatedAt = new Date().toISOString();
    return inc;
  }

  updateStatus(
    tenantId: string,
    incidentId: string,
    status: IncidentStatus,
    assignedAnalyst?: string,
    resolution?: string
  ): SecurityIncident {
    const inc = this.incidents.get(incidentId);
    if (!inc || inc.tenantId !== tenantId) throw new Error('Incident not found');
    inc.status = status;
    if (assignedAnalyst) inc.assignedAnalyst = assignedAnalyst;
    if (resolution) inc.resolution = resolution;
    inc.updatedAt = new Date().toISOString();
    return inc;
  }

  list(tenantId: string): SecurityIncident[] {
    return Array.from(this.incidents.values()).filter((i) => i.tenantId === tenantId);
  }
}
