import json
from datetime import datetime, timezone
from typing import Any
from app.security.redaction.redactor import redact_structured


class StructuredJsonLogger:
    def log(self, level: str, event: str, **fields: Any) -> str:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": level.upper(),
            "event": event,
            **redact_structured(fields),
        }
        return json.dumps(entry, sort_keys=True)


class MetricsRegistry:
    def __init__(self) -> None:
        self._counters: dict[str, int] = {}

    def inc(self, name: str, value: int = 1) -> None:
        self._counters[name] = self._counters.get(name, 0) + value

    def snapshot(self) -> dict[str, int]:
        return dict(self._counters)
