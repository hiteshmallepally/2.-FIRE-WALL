# OWASP Top 10 for LLM Applications (2025 Edition) Mapping

| Risk | Component | Mitigation | Test / Status |
|---|---|---|---|
| LLM01: Prompt Injection | `src/core/pdp.ts`, `detector.py` | Pattern detection + mandatory PDP/PEP | Tested (`security.test.ts`: PASS) |
| LLM02: Sensitive Info Disclosure | `src/observability/logger.ts`, `redactor.py` | Structured JSON/string redaction | Tested (`core.test.ts`: PASS) |
| LLM03: Supply Chain | `package.json`, `requirements.txt` | Pinned dependencies, CI scanning | Configured (`ci.yml`) |
| LLM05: Improper Output Handling | `redactor.py`, `http_adapter.py` | Output size limits & redaction | Implemented |
| LLM06: Excessive Agency | `pdp.ts`, `pep.ts`, `approval_binding.py` | Allowlists, RBAC, human approvals | Tested (`core.test.ts`: PASS) |
| LLM10: Unbounded Consumption | `governance/service.ts`, `rate_limiter.py` | Per-tenant quotas & rate limits | Tested (`core.test.ts`: PASS) |
