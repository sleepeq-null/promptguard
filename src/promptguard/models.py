"""Shared types for detectors and guard results."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return ["low", "medium", "high", "critical"].index(self.value)


class Action(str, Enum):
    """What a guard decided to do, in increasing order of severity."""

    ALLOW = "allow"     # nothing found
    FLAG = "flag"       # found something; let it through but report it
    REDACT = "redact"   # found sensitive data; the text was rewritten to remove it
    BLOCK = "block"     # unsafe; the caller should not proceed

    @property
    def rank(self) -> int:
        return ["allow", "flag", "redact", "block"].index(self.value)


@dataclass(frozen=True)
class Detection:
    """One thing a detector found."""

    detector: str
    category: str
    severity: Severity
    message: str
    span: tuple[int, int] | None = None   # (start, end) in the scanned text
    excerpt: str = ""                     # short, already-safe snippet for the report


@dataclass
class DetectorResult:
    """What a single detector returns: findings plus an optionally rewritten text."""

    detections: list[Detection] = field(default_factory=list)
    redacted_text: str | None = None      # set only when the detector rewrote the text
