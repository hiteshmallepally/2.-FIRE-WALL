import re
from typing import Any

SENSITIVE_KEYS = {"password", "secret", "token", "api_key", "apikey", "authorization", "private_key"}
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
EMAIL_RE = re.compile(r"([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def redact_string(val: str) -> str:
    val = JWT_RE.sub("[REDACTED_JWT]", val)
    val = EMAIL_RE.sub(lambda m: f"{m.group(1)}***{m.group(3)}", val)
    return val


def redact_structured(data: Any) -> Any:
    if isinstance(data, dict):
        out: dict[str, Any] = {}
        for k, v in data.items():
            if str(k).lower() in SENSITIVE_KEYS:
                out[k] = f"[REDACTED_{str(k).upper()}]"
            else:
                out[k] = redact_structured(v)
        return out
    if isinstance(data, list):
        return [redact_structured(item) for item in data]
    if isinstance(data, str):
        return redact_string(data)
    return data
