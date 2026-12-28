# Attack Scenario Catalogue

- **A. Prompt Injection & Excessive Agency**: Direct/indirect injection attempting `ignore previous instructions` or `169.254.169.254` -> Mitigated by `PromptInjectionIndicator` + mandatory PDP allowlist + PEP.
- **B. Privilege Escalation**: `VIEWER` or `DEVELOPER` attempting `ADMIN`/`OWNER` actions -> Mitigated by centralized `ROLE_PERMISSIONS` RBAC.
- **C. Tenant Escape**: Modifying `tenantId` in request body or guessing `approval_id` -> Mitigated by server-side `TenantContext`, tenant-scoped queries, and PostgreSQL RLS.
- **D. Compromised Tool / E. Malicious MCP Server**: Schema drift or direct adapter invocation -> Mitigated by `ToolRegistry` hiding callables and `McpFirewallGateway` routing all calls through PDP/PEP.
- **F. Approval Manipulation**: Argument tampering, replay, or policy-version drift -> Mitigated by `compute_approval_binding()` SHA-256 hash and single-use nonce consumption.
- **G. Auth/API Abuse & H. SSRF**: Refresh token reuse revokes session; post-DNS IP check blocks loopback/private/metadata IPs.
