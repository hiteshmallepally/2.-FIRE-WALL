import re
from typing import Any

FORBIDDEN_SQL = re.compile(r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|GRANT|REVOKE)\b", re.IGNORECASE)


def validate_readonly_query(sql: str, allowed_tables: set[str]) -> None:
    stripped = sql.strip()
    if ";" in stripped.rstrip(";"):
        raise PermissionError("Multiple SQL statements are not allowed")
    if not stripped.upper().startswith("SELECT "):
        raise PermissionError("Only SELECT queries are permitted")
    if FORBIDDEN_SQL.search(stripped):
        raise PermissionError("Write or DDL SQL operation rejected")
    if not any(re.search(rf"\b{re.escape(t)}\b", stripped) for t in allowed_tables):
        raise PermissionError("Query must reference an allowlisted table")


class ReadOnlyDatabaseAdapter:
    def __init__(self, allowed_tables: set[str], max_rows: int = 100) -> None:
        self._allowed_tables = allowed_tables
        self._max_rows = max_rows

    def query(self, sql: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        validate_readonly_query(sql, self._allowed_tables)
        return {"status": "validated", "max_rows": self._max_rows, "params_count": len(params or {})}
