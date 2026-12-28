# SDK Compatibility Matrix

| Firewall API | SDK | Status | Notes |
|---|---|---|---|
| `v1` (Node.js 24) | `sdk/python/tcf_sdk.py` | Supported | Verified against `/v1/firewall/evaluate`, `/v1/firewall/execute`, `/v1/approvals/resolve` |
| `v1` (FastAPI) | `firewall-engine/firewall_sdk` (`1.x`) | Supported | Targets `/execute` with `Authorization: Bearer` & `Idempotency-Key` |
