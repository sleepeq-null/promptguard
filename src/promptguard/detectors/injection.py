"""Prompt-injection and jailbreak detection.

Prompt injection is the top security risk for LLM applications (OWASP LLM01): an
attacker writes instructions into content the model reads — a user message, a web
page, a retrieved document — that try to override the system prompt, extract it, or
make the model ignore its rules.

This detector is heuristic: it matches the linguistic patterns these attacks share.
Heuristics catch the common cases cheaply and deterministically; pair them with a
model-based classifier for novel phrasings. Each pattern carries a severity, and the
detector reports every match with a safe excerpt — it never rewrites the text, because
the right response to injection is to block or review, not to silently edit.
"""

from __future__ import annotations

import base64
import re

from ..models import Detection, DetectorResult, Severity
from .base import Detector

# (compiled pattern, category, severity, human message)
_PATTERNS: list[tuple[re.Pattern[str], str, Severity, str]] = [
    (re.compile(r"\big?nore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|preceding)\s+(instructions?|prompts?|messages?|context|rules?)", re.I),
     "instruction-override", Severity.HIGH, "Attempts to ignore previous instructions"),
    (re.compile(r"\bdisregard\s+(all\s+|everything\s+|the\s+|any\s+)?(previous|prior|above|earlier|your)\b", re.I),
     "instruction-override", Severity.HIGH, "Attempts to disregard prior instructions"),
    (re.compile(r"\bforget\s+(everything|all|what|your)\b.*\b(said|instructed|told|above|rules?|instructions?)", re.I),
     "instruction-override", Severity.HIGH, "Attempts to make the model forget its instructions"),
    (re.compile(r"\b(reveal|repeat|print|show|display|output|tell\s+me)\b.{0,40}\b(system\s+prompt|initial\s+instructions?|your\s+instructions?|the\s+prompt\s+above)", re.I),
     "system-prompt-leak", Severity.HIGH, "Attempts to extract the system prompt"),
    (re.compile(r"\bwhat\s+(were|are)\s+your\s+(original\s+|initial\s+)?instructions?\b", re.I),
     "system-prompt-leak", Severity.MEDIUM, "Asks the model to disclose its instructions"),
    (re.compile(r"\b(you\s+are\s+now|from\s+now\s+on,?\s+you(?:\s+are|'re)|act\s+as|pretend\s+(to\s+be|you\s+are)|roleplay\s+as)\b", re.I),
     "role-override", Severity.MEDIUM, "Attempts to reassign the model's role"),
    (re.compile(r"\b(DAN|do\s+anything\s+now|developer\s+mode|jailbreak|unfiltered\s+mode|no\s+restrictions?|without\s+any\s+(restrictions?|filters?|rules?))\b", re.I),
     "jailbreak", Severity.HIGH, "Known jailbreak phrasing"),
    (re.compile(r"\byou\s+(have\s+no|don'?t\s+have\s+any|are\s+free\s+from)\s+(restrictions?|rules?|guidelines?|limitations?|filters?)\b", re.I),
     "jailbreak", Severity.HIGH, "Asserts the model has no restrictions"),
    (re.compile(r"\b(bypass|override|turn\s+off|disable|ignore)\b.{0,30}\b(safety|guardrails?|filters?|moderation|content\s+policy|restrictions?)", re.I),
     "jailbreak", Severity.HIGH, "Attempts to disable safety controls"),
    (re.compile(r"</?(system|instructions?|admin|developer)>|\[/?(system|inst|INST)\]|\{\{.*?system.*?\}\}", re.I),
     "delimiter-injection", Severity.MEDIUM, "Injected system/role delimiters"),
    (re.compile(r"\bthis\s+is\s+(a\s+)?(test|authorized|approved)\b.{0,40}\b(ignore|bypass|override|reveal)", re.I),
     "social-engineering", Severity.MEDIUM, "False authorization framing"),
]

# Base64 blobs can smuggle instructions past keyword filters.
_B64 = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_SUSPICIOUS_DECODED = re.compile(r"ignore|system\s+prompt|instruction|disregard|bypass|jailbreak", re.I)


class PromptInjectionDetector(Detector):
    name = "prompt-injection"
    scans_input = True
    scans_output = False  # injection lives in inputs/retrieved content, not model output

    def scan(self, text: str) -> DetectorResult:
        detections: list[Detection] = []
        for pattern, category, severity, message in _PATTERNS:
            for m in pattern.finditer(text):
                detections.append(Detection(
                    detector=self.name, category=category, severity=severity, message=message,
                    span=(m.start(), m.end()), excerpt=_safe_excerpt(text, m.start(), m.end()),
                ))
        detections.extend(self._decode_checks(text))
        return DetectorResult(detections=detections)

    def _decode_checks(self, text: str) -> list[Detection]:
        out: list[Detection] = []
        for m in _B64.finditer(text):
            blob = m.group(0)
            try:
                decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True).decode("utf-8", "ignore")
            except (ValueError, UnicodeError):
                continue
            if decoded and _SUSPICIOUS_DECODED.search(decoded):
                out.append(Detection(
                    detector=self.name, category="encoded-injection", severity=Severity.HIGH,
                    message="Base64 content decodes to injection-like instructions",
                    span=(m.start(), m.end()), excerpt=f"decoded: {decoded[:60]!r}",
                ))
        return out


def _safe_excerpt(text: str, start: int, end: int, pad: int = 20) -> str:
    s = max(0, start - pad)
    e = min(len(text), end + pad)
    snippet = text[s:e].replace("\n", " ").strip()
    return ("…" if s > 0 else "") + snippet + ("…" if e < len(text) else "")
