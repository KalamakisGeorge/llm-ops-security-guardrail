from enum import Enum
from typing import List
from pydantic import BaseModel, Field, model_validator

HIGH_RISK_ACTIONS = {"isolate_host", "revoke_credentials", "modify_firewall", "delete_resource"}


class SeverityLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TriageAssessment(BaseModel):
    incident_summary: str = Field(..., min_length=10, max_length=500)
    severity: SeverityLevel
    confidence: float = Field(..., ge=0.0, le=1.0)
    recommended_actions: List[str] = Field(..., min_length=1)
    human_approval_required: bool = False

    @model_validator(mode="after")
    def enforce_human_in_the_loop(self) -> "TriageAssessment":
        if any(action in HIGH_RISK_ACTIONS for action in self.recommended_actions):
            self.human_approval_required = True
        if self.severity in (SeverityLevel.HIGH, SeverityLevel.CRITICAL) and self.confidence < 0.75:
            self.human_approval_required = True
        return self
