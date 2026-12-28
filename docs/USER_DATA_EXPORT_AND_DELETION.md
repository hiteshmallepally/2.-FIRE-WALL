# User Data Export and Account Deletion

- **Export Lifecycle**: `REQUESTED -> PROCESSING -> COMPLETED -> EXPIRED` (excludes password hashes, signing keys, and API key secrets).
- **Account Deletion**: Revokes active sessions and API keys, blocks deletion of the last active Organization `OWNER` without ownership transfer, and documents delayed expiry in encrypted backups.
