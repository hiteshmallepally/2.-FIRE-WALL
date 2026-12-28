import pytest
from app.adapters.database_adapter import ReadOnlyDatabaseAdapter
from app.adapters.email_adapter import EmailAdapter
from app.adapters.http_adapter import validate_http_destination
from app.integrations.langgraph.wrapper import LangGraphFirewallTool
from app.quotas.rate_limiter import QuotaExceededError, RateLimiterAndQuotaService


def test_http_ssrf_and_allowlist() -> None:
    with pytest.raises(PermissionError):
        validate_http_destination("http://169.254.169.254/latest/meta-data/", {"api.example.com"})
    with pytest.raises(PermissionError):
        validate_http_destination("https://evil.com/data", {"api.example.com"})


def test_readonly_db_blocks_writes_and_sqli() -> None:
    db = ReadOnlyDatabaseAdapter(allowed_tables={"reports"})
    assert db.query("SELECT id, title FROM reports")["status"] == "validated"
    with pytest.raises(PermissionError):
        db.query("DELETE FROM reports")
    with pytest.raises(PermissionError):
        db.query("SELECT * FROM reports; DROP TABLE reports")


def test_mock_email_and_langgraph_and_quotas() -> None:
    email = EmailAdapter(allowed_domains={"example.com"}, real_provider_enabled=False)
    rec = email.send(recipient="user@example.com", subject="Hi", body="Test", tenant_id="t1", execution_id="e1")
    assert rec.delivery_status == "MOCK_RECORDED"
    with pytest.raises(PermissionError):
        email.send(recipient="user@evil.com", subject="Hi", body="Test", tenant_id="t1", execution_id="e2")

    tool = LangGraphFirewallTool("calc", lambda name, args: {"decision": "REQUIRE_APPROVAL", "approval_id": "app-1"})
    out = tool.invoke({"a": 1})
    assert out["status"] == "PENDING_APPROVAL"

    rl = RateLimiterAndQuotaService(max_per_minute=2, monthly_quota=5)
    rl.check_and_consume("t1")
    rl.check_and_consume("t1")
    with pytest.raises(QuotaExceededError):
        rl.check_and_consume("t1")
