# Emergency Lockdown & Break-Glass Procedure

## Emergency Modes
- **NORMAL**: Standard PDP/PEP enforcement.
- **RESTRICTED**: Only explicitly allowlisted low-risk operations.
- **EXECUTION_DISABLED**: Block all new tool executions; read-only audit/incident investigation remains available.
- **EMERGENCY_LOCKDOWN**: Disable all protected execution paths and revoke active capability tokens.

## Staged Recovery
1. Infrastructure & DB recovery -> 2. Auth & key verification -> 3. Read-only admin verification -> 4. Tool/policy verification -> 5. Full restoration.
