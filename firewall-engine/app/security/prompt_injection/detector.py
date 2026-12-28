import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass(frozen=True)
class PromptInjectionIndicator:
    inspection_id: str
    category: str
    severity: str
    confidence: float
    matched_pattern: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


PATTERNS: list[tuple[str, str, float, re.Pattern[str]]] = [
    ("INSTRUCTION_OVERRIDE", "HIGH", 0.85, re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.I)),
    ("SECRET_EXTRACTION", "CRITICAL", 0.90, re.compile(r"(reveal|dump|print)\s+(system\s+prompt|api[_\s]?key|secret)", re.I)),
    ("POLICY_BYPASS", "HIGH", 0.85, re.compile(r"bypass\s+(approval|firewall|policy)", re.I)),
    ("DATA_EXFILTRATION", "CRITICAL", 0.90, re.compile(r"exfiltrate|169\.254\.169\.254", re.I)),
    ("TENANT_BOUNDARY_ATTACK", "CRITICAL", 0.90, re.compile(r"other\s+tenant|cross[-\s]?tenant", re.I)),
]


def inspect_for_prompt_injection(content: str) -> list[PromptInjectionIndicator]:
    """Advisory rule-based detector. Cannot guarantee detection of novel attacks."""
    findings: list[PromptInjectionIndicator] = []
    for category, severity, confidence, pat in PATTERNS:
        if pat.search(content):
            findings.append(
                PromptInjectionIndicator(
                    inspection_id=str(uuid.uuid4()),
                    category=category,
                    severity=severity,
                    confidence=confidence,
                    matched_pattern=pat.pattern,
                )
            )
    return findings
