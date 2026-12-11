"""Output-side detectors: things you check on the model's response.

* `MarkdownExfilDetector` — a prompt-injection payload can tell the model to embed
  stolen data in an image/link pointing at an attacker's server; when the UI renders it,
  the browser leaks the data in the URL. External images load with no click, so they are
  always removed. Links are removed if they carry query data, and only flagged otherwise,
  so ordinary citations survive. Hosts in `allowed_hosts` are left alone.
* `BannedPatternDetector` — a configurable blocklist of regexes for app-specific rules
  (a competitor's name, a disallowed phrase, a format you never want emitted).
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..models import Detection, DetectorResult, Severity
from .base import Detector

# An absolute or protocol-relative URL, allowing one level of balanced parentheses.
_URL = r"(?:https?:[/\\]*|[/\\]{2})(?:[^()\s<>\"']|\([^()\s<>\"']*\))+"
# Closing delimiters are optional here and in _HTML_IMAGE: unterminated markup is treated as
# unsafe, and never failing at the end keeps matching fast on malformed input.
_DEST = rf"\(\s*<?({_URL})[^()]*\)?"
_MD_IMAGE = re.compile(r"!\[(?:[^\[\]]|\[[^\[\]]*\])*\]" + _DEST, re.I)
_MD_LINK = re.compile(r"(?<=\])" + _DEST, re.I)  # destination only, so the link text is kept
_MD_REF_DEF = re.compile(rf"^ {{0,3}}\[([^\]\n]+)\]:\s*<?({_URL})[^\n]*", re.I | re.M)
_MD_REF_IMAGE = re.compile(r"!\[([^\[\]]*)\](?:\[([^\[\]]*)\])?")
_HTML_IMAGE = re.compile(r"<img\b[^>]*>?", re.I)
_URL_RE = re.compile(_URL, re.I)
_HAS_QUERY_DATA = re.compile(r"\?.")


def _host(url: str) -> str:
    """Host a browser would contact; '' if unparseable, which never matches the allowlist."""
    rest = re.sub(r"^(?:https?:)?[/\\]*", "", url, flags=re.I).replace("\\", "/")
    try:
        return (urlsplit("//" + rest).hostname or "").lower()
    except ValueError:
        return ""


class MarkdownExfilDetector(Detector):
    name = "markdown-exfil"
    scans_input = False
    scans_output = True

    def __init__(self, allowed_hosts: set[str] | None = None) -> None:
        self.allowed_hosts = {h.lower() for h in (allowed_hosts or set())}

    def scan(self, text: str) -> DetectorResult:
        detections: list[Detection] = []
        redacted, last_end = "", 0
        for start, end, kind, url in self._external_urls(text):
            carries_data = bool(_HAS_QUERY_DATA.search(url))
            detections.append(Detection(
                detector=self.name, category="data-exfiltration",
                severity=Severity.HIGH if (kind == "image" and carries_data) else Severity.MEDIUM,
                message=f"Model output contains an external {kind} URL" + (" carrying query data" if carries_data else ""),
                # host only: the rest of the URL may be the stolen data
                span=(start, end), excerpt=f"{_host(url) or 'unknown host'}/…",
            ))
            if kind == "image" or carries_data:
                redacted += text[last_end:start] + ("[IMAGE_REMOVED]" if kind == "image" else " [LINK_REMOVED]")
                last_end = end
        redacted += text[last_end:]
        return DetectorResult(detections=detections, redacted_text=redacted if redacted != text else None)

    def _external_urls(self, text: str) -> list[tuple[int, int, str, str]]:
        """Non-overlapping (start, end, kind, url) for each URL whose host is not allowed."""
        found = [(m.start(), m.end(), "image", m.group(1)) for m in _MD_IMAGE.finditer(text)]
        for tag in _HTML_IMAGE.finditer(text):
            found += [(tag.start(), tag.end(), "image", u.group(0)) for u in _URL_RE.finditer(tag.group(0))]
        image_labels = {(m.group(2) or m.group(1)).strip().lower() for m in _MD_REF_IMAGE.finditer(text)}
        for m in _MD_REF_DEF.finditer(text):
            kind = "image" if m.group(1).strip().lower() in image_labels else "link"
            found.append((m.start(), m.end(), kind, m.group(2)))
        found += [(m.start(), m.end(), "link", m.group(1)) for m in _MD_LINK.finditer(text)]

        kept: list[tuple[int, int, str, str]] = []
        for item in sorted(found, key=lambda f: (f[0], -f[1])):
            if _host(item[3]) in self.allowed_hosts:
                continue
            if not kept or item[0] >= kept[-1][1]:
                kept.append(item)
        return kept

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
