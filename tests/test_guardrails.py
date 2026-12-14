import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from src.api.main import app
from src.guardrails.redactor import redact_sensitive_data
from src.guardrails.validator import TriageAssessment

client = TestClient(app)


def test_pii_and_secret_redaction():
    text = "User alice@example.com connected from 10.20.30.40 with token sk-abcdef1234567890abcd"
    res = redact_sensitive_data(text)
    assert "alice@example.com" not in res.sanitized_text
    assert "10.20.30.40" not in res.sanitized_text
    assert "sk-abcdef1234567890abcd" not in res.sanitized_text
    assert res.redacted_counts == {"EMAIL": 1, "IPV4": 1, "API_KEY": 1}


def test_high_risk_action_forces_human_approval():
    assessment = TriageAssessment(
        incident_summary="Suspicious lateral movement detected on production node.",
        severity="high",
        confidence=0.95,
        recommended_actions=["isolate_host"],
        human_approval_required=False,
    )
    assert assessment.human_approval_required is True


def test_invalid_confidence_rejected():
    with pytest.raises(ValidationError):
        TriageAssessment(
            incident_summary="Valid length summary string.",
            severity="low",
            confidence=1.5,
            recommended_actions=["log_and_monitor"],
        )


def test_triage_endpoint_end_to_end():
    resp = client.post(
        "/triage",
        json={"raw_log": "Unauthorized access attempt by user@domain.com from 8.8.8.8"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "[REDACTED_EMAIL]" in body["sanitized_input"]
    assert body["assessment"]["human_approval_required"] is True
