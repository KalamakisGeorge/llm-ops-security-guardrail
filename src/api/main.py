from datetime import datetime, timezone
from fastapi import FastAPI
from pydantic import BaseModel, Field

from src.guardrails.redactor import redact_sensitive_data
from src.guardrails.validator import SeverityLevel, TriageAssessment

app = FastAPI(
    title="LLM Ops & Security Guardrail Service",
    description="Deterministic PII redaction and policy enforcement wrapper for operational AI workflows.",
    version="1.0.0",
)


class LogTriageRequest(BaseModel):
    raw_log: str = Field(..., min_length=5)
    source_service: str = Field("edge-node-01")


def _deterministic_triage_stub(sanitized_log: str) -> dict:
    lower = sanitized_log.lower()
    if "unauthorized" in lower or "brute force" in lower or "failed password" in lower:
        return {
            "incident_summary": "Repeated authentication failures detected from external endpoint.",
            "severity": SeverityLevel.HIGH,
            "confidence": 0.91,
            "recommended_actions": ["block_source_ip", "revoke_credentials"],
        }
    return {
        "incident_summary": "Routine operational event within expected baseline parameters.",
        "severity": SeverityLevel.LOW,
        "confidence": 0.95,
        "recommended_actions": ["log_and_monitor"],
    }


@app.get("/health")
async def health():
    return {"status": "healthy", "timestamp": datetime.now(timezone.utc).isoformat()}


@app.post("/triage")
async def triage_log(req: LogTriageRequest):
    redaction = redact_sensitive_data(req.raw_log)
    raw_model_output = _deterministic_triage_stub(redaction.sanitized_text)
    validated = TriageAssessment(**raw_model_output)

    return {
        "source_service": req.source_service,
        "sanitized_input": redaction.sanitized_text,
        "redacted_entities": redaction.redacted_counts,
        "assessment": validated.model_dump(),
    }
