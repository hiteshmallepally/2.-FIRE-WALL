import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
import jwt


class JwtHandler:
    def __init__(
        self,
        secret_key: str,
        issuer: str = "firewall-engine",
        audience: str = "firewall-api",
        algorithm: str = "HS256",
    ) -> None:
        self._secret_key = secret_key
        self._issuer = issuer
        self._audience = audience
        self._algorithm = algorithm

    def create_access_token(self, user_id: str, expires_minutes: int = 15) -> str:
        now = datetime.now(timezone.utc)
        payload = {
            "sub": user_id,
            "jti": str(uuid.uuid4()),
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=expires_minutes)).timestamp()),
            "iss": self._issuer,
            "aud": self._audience,
        }
        return jwt.encode(payload, self._secret_key, algorithm=self._algorithm)

    def verify_access_token(self, token: str) -> dict[str, Any]:
        return jwt.decode(
            token,
            self._secret_key,
            algorithms=[self._algorithm],
            issuer=self._issuer,
            audience=self._audience,
        )
