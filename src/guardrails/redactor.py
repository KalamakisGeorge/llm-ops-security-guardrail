import re
from dataclasses import dataclass
from typing import Dict, Tuple

PATTERNS: Dict[str, re.Pattern] = {
    "JWT_TOKEN": re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    "API_KEY": re.compile(r"(?:sk-|AKIA)[A-Za-z0-9]{16,}"),
    "EMAIL": re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"),
    "IPV4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "IBAN": re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
}


@dataclass(frozen=True)
class RedactionResult:
    sanitized_text: str
    redacted_counts: Dict[str, int]


def redact_sensitive_data(text: str) -> RedactionResult:
    sanitized = text
    counts: Dict[str, int] = {}

    for label, pattern in PATTERNS.items():
        sanitized, num_subs = pattern.subn(f"[REDACTED_{label}]", sanitized)
        if num_subs > 0:
            counts[label] = num_subs

    return RedactionResult(sanitized_text=sanitized, redacted_counts=counts)
