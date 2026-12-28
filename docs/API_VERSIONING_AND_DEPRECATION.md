# API Versioning and Deprecation Policy

## Versioning Convention
- All production endpoints are versioned under `/v1/...` (Node.js gateway) and `/api/v1/...` (FastAPI).
- Unsupported API versions return HTTP `404` / `400` with a structured JSON error.

## Deprecation Lifecycle
1. **ACTIVE**: Fully supported.
2. **DEPRECATED**: Replacement documented; `Deprecation` and `Sunset` headers returned.
3. **SUNSET**: Planned removal date reached.
4. **RETIRED**: Endpoint removed; returns `410 Gone`.
