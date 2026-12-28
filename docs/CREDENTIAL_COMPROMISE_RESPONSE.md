# Compromised Credential Response

1. **API Key**: Revoke via `ApiKeyService.revoke_key()` / `AuthService.revokeApiKey()`, record `SecurityIncident`, and audit.
2. **Refresh Token**: Reuse automatically revokes the entire session (`AuthService.rotateRefreshToken()`).
3. **JWT Signing Key**: Rotate signing key, reject tokens signed with the compromised key, and force re-authentication.
