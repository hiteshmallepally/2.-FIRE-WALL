# Database Recovery Drills

## Drill Procedure (Isolated Environment)
1. Select encrypted backup and verify integrity.
2. Restore into isolated DB instance (never overwrite production).
3. Verify tenant isolation, policies, approvals, and `HashChainedAuditStore.verify_chain()`.
4. Start API and run `GET /health` + `npm test`.
