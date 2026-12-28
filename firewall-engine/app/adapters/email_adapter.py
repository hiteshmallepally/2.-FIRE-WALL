from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass(frozen=True)
class MockEmailRecord:
    recipient: str
    subject: str
    body: str
    tenant_id: str
    execution_id: str
    delivery_status: str = "MOCK_RECORDED"
    recorded_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class EmailAdapter:
    def __init__(self, allowed_domains: set[str], real_provider_enabled: bool = False) -> None:
        self._allowed_domains = allowed_domains
        self._real_provider_enabled = real_provider_enabled
        self.sent_mock_emails: list[MockEmailRecord] = []

    def send(self, *, recipient: str, subject: str, body: str, tenant_id: str, execution_id: str) -> MockEmailRecord:
        if "@" not in recipient:
            raise ValueError("Invalid recipient email")
        domain = recipient.split("@", 1)[1].lower()
        if domain not in self._allowed_domains:
            raise PermissionError(f"Recipient domain '{domain}' not allowed")
        if self._real_provider_enabled:
            raise RuntimeError("Real email provider requires explicit SMTP/API credentials")
        rec = MockEmailRecord(
            recipient=recipient,
            subject=subject,
            body=body,
            tenant_id=tenant_id,
            execution_id=execution_id,
        )
        self.sent_mock_emails.append(rec)
        return rec
