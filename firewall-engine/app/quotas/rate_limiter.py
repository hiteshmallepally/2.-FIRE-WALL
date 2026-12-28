import time


class QuotaExceededError(Exception):
    pass


class RateLimiterAndQuotaService:
    def __init__(self, max_per_minute: int = 60, monthly_quota: int = 1000) -> None:
        self._max_per_minute = max_per_minute
        self._monthly_quota = monthly_quota
        self._windows: dict[str, list[float]] = {}
        self._usage: dict[str, int] = {}

    def check_and_consume(self, tenant_id: str) -> None:
        now = time.monotonic()
        win = [t for t in self._windows.get(tenant_id, []) if now - t < 60.0]
        if len(win) >= self._max_per_minute:
            raise QuotaExceededError("Rate limit exceeded (429)")
        used = self._usage.get(tenant_id, 0) + 1
        if used > self._monthly_quota:
            raise QuotaExceededError("Monthly execution quota exceeded")
        win.append(now)
        self._windows[tenant_id] = win
        self._usage[tenant_id] = used
