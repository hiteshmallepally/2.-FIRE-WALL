# RPO and RTO Targets

| Component | Target RPO | Target RTO | Actual Drill Result |
|---|---|---|---|
| PostgreSQL / `tcf.db` | <= 24h (daily backup) | <= 30m | `NOT_TESTED` (cloud DB not provisioned) |
| Audit data | <= 24h | <= 30m | `NOT_TESTED` |
| Backend API | 0 (stateless) | <= 5m | `NOT_TESTED` |
| Redis | Ephemeral cache | <= 5m | `NOT_TESTED` |
