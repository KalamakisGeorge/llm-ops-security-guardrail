# LLM Ops & Security Guardrail Service

![CI Status](https://github.com/KalamakisGeorge/llm-ops-security-guardrail/actions/workflows/ci.yml/badge.svg)
![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)
![Security](https://img.shields.io/badge/Security-PII%20Redaction%20%26%20Policy%20Gates-red.svg)

A production-oriented **deterministic guardrail and evaluation microservice** for LLM-powered operational and security log triage. Built in Python (`FastAPI` + `Pydantic`), it strips sensitive PII/secrets before inference, enforces strict output schema and action-policy gates, and runs a quantitative baseline evaluation harness in CI.

---

## Architecture Overview

```mermaid
flowchart LR
    A[Raw System / Security Logs] --> B[PII & Secrets Redactor<br/>API Keys, JWTs, Emails, IPs]
    B --> C[LLM Triage Engine<br/>Structured Prompting]
    C --> D[Deterministic Policy Gate<br/>Pydantic Schema + Human Approval Check]
    D -->|Verified JSON| E[SOC / Ops Dashboard<br/>& Tamper-Evident Audit Log]
```

---

## Key Engineering Features

* **Pre-Inference PII & Secrets Redaction (`src/guardrails/redactor.py`):** Automatically masks Bearer/JWT tokens, AWS-style keys, email addresses, IPv4 addresses, and IBAN strings before external model calls.
* **Post-Inference Deterministic Policy Gate (`src/guardrails/validator.py`):** Validates model outputs against strict `Pydantic` schemas and flags high-risk remediation actions (e.g., `isolate_host`, `revoke_credentials`, `modify_firewall`) as requiring `human_approval_required=True`.
* **Quantitative Baseline Evaluation Harness (`src/evals/benchmark.py`):** Evaluates redaction recall, schema compliance rate, and end-to-end latency across a golden dataset—enforced automatically in GitHub Actions CI.

---

## Quickstart

### 1. Run Locally
```bash
pip install -r requirements.txt
uvicorn src.api.main:app --reload --port 8001
```

### 2. Run Quantitative Evaluation Benchmark
```bash
python -m src.evals.benchmark
```

### 3. Run Automated Tests
```bash
pytest -v
```
