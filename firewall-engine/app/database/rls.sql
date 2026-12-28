-- PostgreSQL Row-Level Security (RLS) for Multi-Tenant Isolation
-- Usage inside each transaction: SET LOCAL app.current_organization_id = '<org_uuid>';

ALTER TABLE organization_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE organization_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_policies ON organization_policies
  USING (organization_id = current_setting('app.current_organization_id', true)::uuid);

ALTER TABLE organization_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE organization_executions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_executions ON organization_executions
  USING (organization_id = current_setting('app.current_organization_id', true)::uuid);

ALTER TABLE organization_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE organization_approvals FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_approvals ON organization_approvals
  USING (organization_id = current_setting('app.current_organization_id', true)::uuid);

ALTER TABLE organization_audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE organization_audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_audit ON organization_audit_events
  USING (organization_id = current_setting('app.current_organization_id', true)::uuid);

ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_api_keys ON api_keys
  USING (organization_id = current_setting('app.current_organization_id', true)::uuid);

ALTER TABLE service_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE service_accounts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_service_accounts ON service_accounts
  USING (organization_id = current_setting('app.current_organization_id', true)::uuid);
