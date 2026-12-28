from dataclasses import dataclass
from typing import Any
from app.core.enums import RiskLevel


@dataclass(frozen=True)
class RiskAssessment:
    risk_score: int
    risk_level: RiskLevel
    risk_factors: list[str]


class RiskEngine:
    """Computes risk score (0-100). Never grants authorization independently."""

    def assess(self, tool_risk_level: str, tool_name: str, arguments: dict[str, Any]) -> RiskAssessment:
        score = {"LOW": 10, "MODERATE": 30, "HIGH": 60, "CRITICAL": 85}.get(tool_risk_level.upper(), 50)
        factors: list[str] = [f"Base tool risk: {tool_risk_level.upper()}"]

        if any(k in tool_name for k in ("delete", "drop", "exec", "shell")):
            score = min(100, score + 20)
            factors.append("Destructive operation indicator")

        serialized = str(arguments).lower()
        if ".." in serialized or "169.254.169.254" in serialized:
            score = min(100, score + 30)
            factors.append("Suspicious path or metadata IP indicator")

        if score <= 20:
            level = RiskLevel.LOW
        elif score <= 40:
            level = RiskLevel.MODERATE
        elif score <= 70:
            level = RiskLevel.HIGH
        else:
            level = RiskLevel.CRITICAL

        return RiskAssessment(risk_score=score, risk_level=level, risk_factors=factors)
