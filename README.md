# Tool-Call Firewall (TCF)

Zero-Trust AI Agent Security Platform implementing a strict **Policy Decision Point (PDP)** and **Policy Enforcement Point (PEP)** architecture with TOCTOU protections, short-lived capability tokens, envelope-encrypted secrets, multi-tenant governance, and `tcf` CLI.

## Architecture

```
Agent / MCP Client
       │
       ▼
  [ PEP Gateway ] ──(1. Evaluate)──▶ [ PDP ] (Never executes tools)
       │                                │
       │◀──(2. Short-lived Capability)──┘
       │
  [3. TOCTOU & Replay Checks] (Path realpath, DNS/SSRF, Agent & Policy Version)
       │
       ▼
  [ Tool Execution ] ──▶ [ Audit Log / Webhooks / Incidents ]
```

## Quick Start

```bash
npm test
node src/cli/tcf.ts doctor
npm start
```
