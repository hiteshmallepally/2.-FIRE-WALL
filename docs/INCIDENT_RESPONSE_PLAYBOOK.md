# Incident Response Playbook

## Severity Classification
- **SEV-1 (Critical)**: Active cross-tenant breach, compromised signing key, or audit integrity failure.
- **SEV-2 (High)**: Repeated prompt injection, SSRF attempt, or compromised API key.
- **SEV-3 (Medium)**: Isolated policy violation or rate-limit abuse.
- **SEV-4 (Low)**: Suspicious activity requiring review.

## Lifecycle
`DETECTED -> TRIAGED -> INVESTIGATING -> CONTAINMENT_IN_PROGRESS -> CONTAINED -> RECOVERY_IN_PROGRESS -> RECOVERED -> CLOSED`
