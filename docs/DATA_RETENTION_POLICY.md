# Data Retention Policy

- Retention is configurable per organization plan (`free`: 7 days, `pro`: 90 days, `org`: 365 days in `src/governance/service.ts`).
- Records under active security investigation (`SecurityIncident`) are preserved and never auto-deleted.
- Account deletion anonymizes/removes personal profile data without silently erasing required security audit evidence.
