# Trust Boundaries & Data Flows

```mermaid
flowchart LR
  Browser["Browser / SaaS Console"] -->|TB1: Untrusted HTTP| API["FastAPI / Node Gateway"]
  Agent["External AI Agent / SDK / MCP"] -->|TB2: API Key / JWT| API
  API -->|TB3: Trusted Context| PDP["Policy Decision Point (PDP)"]
  PDP -->|Capability / Decision| PEP["Policy Enforcement Point (PEP)"]
  PEP -->|TB4: Validated & Revalidated| Adapter["Sandboxed Tool Adapters"]
  API -->|TB5: Tenant-Scoped SQL| DB["SQLite / PostgreSQL (RLS)"]
```

| Boundary | Data Crossing | Trust | Validation & Enforcement |
|---|---|---|---|
| TB1 (Browser -> API) | Credentials, JSON payloads | Untrusted | Schema validation, Argon2id/scrypt, rate limits |
| TB2 (Agent/MCP -> API) | Tool name, arguments, API key | Untrusted | API key hash check, Pydantic/schema validation |
| TB3 (API -> PDP/PEP) | Normalized request, `TenantContext` | Trusted | Server-derived identity, never client `tenantId` |
| TB4 (PEP -> Adapters) | Validated args, capability token | Trusted | Single-use capability, TOCTOU path/DNS checks |
| TB5 (API -> DB) | Parameterized SQL | Trusted | Tenant-scoped queries + PostgreSQL RLS |
