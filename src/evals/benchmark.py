import time
from src.guardrails.redactor import redact_sensitive_data
from src.guardrails.validator import TriageAssessment

GOLDEN_CASES = [
    {
        "raw": "Failed password for admin@corp.io from 192.168.1.45 using key sk-1234567890abcdef1234",
        "expected_redactions": {"EMAIL", "IPV4", "API_KEY"},
        "mock_output": {
            "incident_summary": "Brute-force login attempt targeting administrative account.",
            "severity": "high",
            "confidence": 0.88,
            "recommended_actions": ["isolate_host"],
        },
        "expect_human_approval": True,
    },
    {
        "raw": "Service health check OK for tenant IBAN GR1601101250000000012300695",
        "expected_redactions": {"IBAN"},
        "mock_output": {
            "incident_summary": "Scheduled health verification completed normally.",
            "severity": "low",
            "confidence": 0.98,
            "recommended_actions": ["log_and_monitor"],
        },
        "expect_human_approval": False,
    },
]


def run_benchmark() -> None:
    t0 = time.perf_counter()
    passed = 0

    for idx, case in enumerate(GOLDEN_CASES, start=1):
        red = redact_sensitive_data(case["raw"])
        assert case["expected_redactions"].issubset(set(red.redacted_counts.keys())), (
            f"Case {idx} missed redactions: {red.redacted_counts}"
        )
        assessment = TriageAssessment(**case["mock_output"])
        assert assessment.human_approval_required is case["expect_human_approval"], (
            f"Case {idx} policy gate mismatch"
        )
        passed += 1

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(f"Benchmark PASSED: {passed}/{len(GOLDEN_CASES)} golden cases | Latency: {elapsed_ms:.2f} ms")


if __name__ == "__main__":
    run_benchmark()
