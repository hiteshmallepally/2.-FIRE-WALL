# External LLM Data Processing

- External LLM processing is **disabled by default**; prompt-injection detection (`detector.py`, `pdp.ts`) uses local deterministic rules.
- When an external LLM provider is explicitly configured, sensitive keys, tokens, and PII are redacted via `redactSensitive()` / `redact_structured()` prior to transmission.
