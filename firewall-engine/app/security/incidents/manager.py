import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class SecurityIncident:
    incident_id: str
    tenant_id: str
    category: str
    severity: str
    status: str = "DETECTED"
    event_count: int = 1
    notes: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class IncidentManager:
    def __init__(self) -> None:
        self._incidents: dict[str, SecurityIncident] = {}
        self._dedup: dict[tuple[str, str], str] = {}

    def record_detection(self, tenant_id: str, category: str, severity: str) -> SecurityIncident:
        key = (tenant_id, category)
        existing_id = self._dedup.get(key)
        if existing_id and existing_id in self._incidents:
            inc = self._incidents[existing_id]
            inc.event_count += 1
            return inc
        inc = SecurityIncident(
            incident_id=str(uuid.uuid4()),
            tenant_id=tenant_id,
            category=category,
            severity=severity,
        )
        self._incidents[inc.incident_id] = inc
        self._dedup[key] = inc.incident_id
        return inc

    def transition(self, tenant_id: str, incident_id: str, new_status: str, note: str = "") -> SecurityIncident:
        inc = self._incidents.get(incident_id)
        if not inc or inc.tenant_id != tenant_id:
            raise PermissionError("Incident not found for tenant")
        inc.status = new_status
        if note:
            inc.notes.append(note)
        return inc
