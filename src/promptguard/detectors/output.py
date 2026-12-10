"""Output-side detectors: things you check on the model's response.

* `MarkdownExfilDetector` — a prompt-injection payload can tell the model to embed
  stolen data in a markdown image/link pointing at an attacker's server; when the UI
  renders it, the browser leaks the data in the URL. Flagging external image/link URLs
  in output is a cheap, effective guard against this exfiltration channel.
* `BannedPatternDetector` — a configurable blocklist of regexes for app-specific rules
  (a competitor's name, a disallowed phrase, a format you never want emitted).
"""

from __future__ import annotations

import re

from ..models import Detection, DetectorResult, Severity
from .base import Detector

_MD_IMAGE = re.compile(r"!\[[^\]]*\]\((https?://[^)]+)\)")
_MD_LINK = re.compile(r"(?<!!)\[[^\]]+\]\((https?://[^)]+)\)")
_HAS_QUERY_DATA = re.compile(r"\?[^)]*=[^)]+")


class MarkdownExfilDetector(Detector):
    name = "markdown-exfil"
    scans_input = False
    scans_output = True

    def __init__(self, allowed_hosts: set[str] | None = None) -> None:
        self.allowed_hosts = {h.lower() for h in (allowed_hosts or set())}

    def scan(self, text: str) -> DetectorResult:
        detections: list[Detection] = []
        for pattern, kind in ((_MD_IMAGE, "image"), (_MD_LINK, "link")):
            for m in pattern.finditer(text):
                url = m.group(1)
                host = re.sub(r"^https?://", "", url).split("/")[0].split(":")[0].lower()
                if host in self.allowed_hosts:
                    continue
                # an image that auto-loads a URL carrying query data is the real exfil risk
                carries_data = bool(_HAS_QUERY_DATA.search(url))
                severity = Severity.HIGH if (kind == "image" and carries_data) else Severity.MEDIUM
                detections.append(Detection(
                    detector=self.name, category="data-exfiltration", severity=severity,
                    message=f"Model output contains an external {kind} URL" + (" carrying query data" if carries_data else ""),
                    span=(m.start(), m.end()), excerpt=url[:80],
                ))
        return DetectorResult(detections=detections)


class BannedPatternDetector(Detector):
    """Configurable: flag any of a set of regexes in input and/or output."""

    def __init__(
        self,
        patterns: list[str],
        name: str = "banned-pattern",
        category: str = "policy",
        severity: Severity = Severity.MEDIUM,
        scans_input: bool = False,
        scans_output: bool = True,
        flags: int = re.I,
    ) -> None:
        self.name = name
        self.category = category
        self.severity = severity
        self.scans_input = scans_input
        self.scans_output = scans_output
        self._patterns = [re.compile(p, flags) for p in patterns]

    def scan(self, text: str) -> DetectorResult:
        detections: list[Detection] = []
        for pattern in self._patterns:
            for m in pattern.finditer(text):
                detections.append(Detection(
                    detector=self.name, category=self.category, severity=self.severity,
                    message=f"Matched banned pattern /{pattern.pattern}/",
                    span=(m.start(), m.end()), excerpt=m.group(0)[:60],
                ))
        return DetectorResult(detections=detections)
