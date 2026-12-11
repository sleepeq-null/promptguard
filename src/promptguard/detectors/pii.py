"""PII detection and redaction.

Finds personal data in text and rewrites it to typed placeholders like
[EMAIL] or [CREDIT_CARD]. Use it on input (so user-pasted PII never reaches
the model or your logs) and on output (so the model can't echo PII back).

Credit cards are validated with the Luhn checksum to cut false positives from
any 16-digit number. Redaction preserves the rest of the text intact.
"""

from __future__ import annotations

import re

from ..models import Detection, DetectorResult, Severity
from .base import Detector


def luhn_valid(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if len(digits) < 13:
        return False
    total, parity = 0, len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# (name, pattern, placeholder, severity, optional validator)
_RULES = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL]", Severity.MEDIUM, None),
    ("ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), "[SSN]", Severity.CRITICAL, None),
    ("credit_card", re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[CREDIT_CARD]", Severity.CRITICAL, luhn_valid),
    ("phone", re.compile(r"(?<!\d)(?:\+?1[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?!\d)"), "[PHONE]", Severity.MEDIUM, None),
    ("ip_address", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), "[IP]", Severity.LOW, None),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"), "[IBAN]", Severity.HIGH, None),
]


class PIIDetector(Detector):
    name = "pii"
    scans_input = True
    scans_output = True

    def scan(self, text: str, redact_at: Severity = Severity.LOW) -> DetectorResult:
        """Report all PII found; rewrite only findings at or above `redact_at`."""
        spans: list[tuple[int, int, str, str, Severity]] = []
        for pii_type, pattern, placeholder, severity, validator in _RULES:
            for m in pattern.finditer(text):
                if validator and not validator(m.group(0)):
                    continue
                spans.append((m.start(), m.end(), pii_type, placeholder, severity))

        spans = _dedupe_overlaps(spans)
        detections: list[Detection] = []
        # redact from the end so earlier offsets stay valid
        redacted = text
        for start, end, pii_type, placeholder, severity in sorted(spans, key=lambda s: s[0]):
            detections.append(Detection(
                detector=self.name, category=pii_type, severity=severity,
                message=f"{pii_type.replace('_', ' ')} detected", span=(start, end),
                excerpt=_mask(text[start:end]),
            ))
        for start, end, _pii, placeholder, severity in sorted(spans, key=lambda s: s[0], reverse=True):
            if severity.rank >= redact_at.rank:
                redacted = redacted[:start] + placeholder + redacted[end:]

        return DetectorResult(detections=detections, redacted_text=redacted if redacted != text else None)


def _dedupe_overlaps(spans):
    """Keep the longest match when spans overlap (e.g. card vs phone on digit runs)."""
    spans = sorted(spans, key=lambda s: (s[0], -(s[1] - s[0])))
    kept: list = []
    last_end = -1
    for s in spans:
        if s[0] >= last_end:
            kept.append(s)
            last_end = s[1]
    return kept


def _mask(value: str) -> str:
    digits = [c for c in value if c.isalnum()]
    if len(digits) <= 4:
        return "*" * len(value)
    return value[:2] + "***" + value[-2:]
