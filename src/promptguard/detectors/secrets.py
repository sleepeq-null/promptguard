"""Secret and credential detection.

Catches API keys, tokens and private keys before they are sent to a model, logged,
or returned to a user. Matches are redacted to a typed placeholder; the secret value
itself is never kept in a detection (only a short masked hint), so the guard's own
report can't become a new leak.
"""

from __future__ import annotations

import re

from ..models import Detection, DetectorResult, Severity
from .base import Detector

_RULES = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[AWS_ACCESS_KEY]"),
    ("aws_secret_key", re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})"), "[AWS_SECRET_KEY]"),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), "[ANTHROPIC_KEY]"),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{20,}\b"), "[OPENAI_KEY]"),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b"), "[GITHUB_TOKEN]"),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[SLACK_TOKEN]"),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[GOOGLE_API_KEY]"),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b"), "[STRIPE_KEY]"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[JWT]"),
    # Match the whole block, not just the header: the key material is the body. If the END
    # line is missing (a truncated paste), redact to the end of the text rather than leak it.
    ("private_key", re.compile(
        r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
        r".*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|\Z)", re.S), "[PRIVATE_KEY]"),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{20,}=*"), "[BEARER_TOKEN]"),
]


class SecretDetector(Detector):
    name = "secrets"
    scans_input = True
    scans_output = True

    def scan(self, text: str) -> DetectorResult:
        spans: list[tuple[int, int, str, str]] = []
        for secret_type, pattern, placeholder in _RULES:
            for m in pattern.finditer(text):
                # if the pattern has a capturing group, redact just the secret part
                start, end = (m.start(1), m.end(1)) if m.groups() else (m.start(), m.end())
                spans.append((start, end, secret_type, placeholder))

        spans = _dedupe(spans)
        detections = [
            Detection(detector=self.name, category=stype, severity=Severity.CRITICAL,
                      message=f"{stype.replace('_', ' ')} detected", span=(s, e),
                      excerpt=_hint(text[s:e]))
            for s, e, stype, _ph in sorted(spans, key=lambda x: x[0])
        ]
        redacted = text
        for s, e, _stype, ph in sorted(spans, key=lambda x: x[0], reverse=True):
            redacted = redacted[:s] + ph + redacted[e:]
        return DetectorResult(detections=detections, redacted_text=redacted if detections else None)


def _dedupe(spans):
    spans = sorted(spans, key=lambda s: (s[0], -(s[1] - s[0])))
    kept, last_end = [], -1
    for s in spans:
        if s[0] >= last_end:
            kept.append(s)
            last_end = s[1]
    return kept


def _hint(value: str) -> str:
    v = value.strip()
    return (v[:4] + "…" + v[-2:]) if len(v) > 8 else "****"
