"""The Guard: run a set of detectors over input or output and decide an action.

Policy, in one place and easy to reason about:

* A prompt-injection or jailbreak finding at HIGH or above  -> BLOCK (don't call the model).
* Any secret, or PII at or above `redact_pii_at`            -> REDACT (rewrite, then continue).
* An external image, or a link carrying data, in output      -> REDACT (remove the URL).
* Anything else found                                        -> FLAG (continue, but report).
* Nothing found                                              -> ALLOW.

`protect()` wraps the whole request: it guards the input, stops on a block, redacts if
needed, calls your model function, then guards the output the same way — so a single call
site gets both layers.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from .detectors import (
    Detector,
    MarkdownExfilDetector,
    PIIDetector,
    PromptInjectionDetector,
    SecretDetector,
)
from .models import Action, Detection, Severity


@dataclass
class GuardResult:
    action: Action
    text: str                      # possibly redacted text to use downstream
    detections: list[Detection] = field(default_factory=list)
    original_text: str = ""

    @property
    def blocked(self) -> bool:
        return self.action == Action.BLOCK

    @property
    def modified(self) -> bool:
        return self.text != self.original_text

    def highest_severity(self) -> Severity | None:
        return max((d.severity for d in self.detections), key=lambda s: s.rank, default=None)

    def summary(self) -> str:
        if self.action == Action.ALLOW:
            return "allow — no issues found"
        cats = ", ".join(sorted({d.category for d in self.detections}))
        return f"{self.action.value} — {len(self.detections)} finding(s): {cats}"


class BlockedError(RuntimeError):
    """Raised by protect() when input or output is blocked."""

    def __init__(self, result: GuardResult) -> None:
        self.result = result
        super().__init__(result.summary())


class Guard:
    def __init__(
        self,
        input_detectors: list[Detector] | None = None,
        output_detectors: list[Detector] | None = None,
        block_injection_at: Severity = Severity.HIGH,
        redact_pii_at: Severity = Severity.LOW,
    ) -> None:
        self.input_detectors = input_detectors if input_detectors is not None else self._default_input()
        self.output_detectors = output_detectors if output_detectors is not None else self._default_output()
        self.block_injection_at = block_injection_at
        self.redact_pii_at = redact_pii_at

    @staticmethod
    def _default_input() -> list[Detector]:
        return [PromptInjectionDetector(), SecretDetector(), PIIDetector()]

    @staticmethod
    def _default_output() -> list[Detector]:
        return [SecretDetector(), PIIDetector(), MarkdownExfilDetector()]

    # ---- core ------------------------------------------------------------- #
    def _run(self, text: str, detectors: list[Detector]) -> GuardResult:
        all_detections: list[Detection] = []
        current = text
        for det in detectors:
            if isinstance(det, PIIDetector):
                result = det.scan(current, redact_at=self.redact_pii_at)
            else:
                result = det.scan(current)
            all_detections.extend(result.detections)
            if result.redacted_text is not None:
                current = result.redacted_text  # chain redactions

        action = self._decide(all_detections, redacted=current != text)
        return GuardResult(action=action, text=current, detections=all_detections, original_text=text)

    def check_input(self, text: str) -> GuardResult:
        return self._run(text, self.input_detectors)

    def check_output(self, text: str) -> GuardResult:
        return self._run(text, self.output_detectors)

    def _decide(self, detections: list[Detection], redacted: bool) -> Action:
        if not detections:
            return Action.ALLOW
        for d in detections:
            if d.detector == "prompt-injection" and d.severity.rank >= self.block_injection_at.rank:
                return Action.BLOCK
        if redacted:
            return Action.REDACT
        return Action.FLAG

    # ---- end-to-end wrapper ---------------------------------------------- #
    def protect(self, user_input: str, model_fn: Callable[[str], str]) -> GuardResult:
        """Guard the input, call model_fn with safe text, then guard the output.

        Raises BlockedError if either side is blocked. Returns the output GuardResult,
        whose `.text` has secrets, PII and data-leaking URLs removed.
        """
        in_result = self.check_input(user_input)
        if in_result.blocked:
            raise BlockedError(in_result)
        raw_output = model_fn(in_result.text)   # in_result.text is redacted if needed
        out_result = self.check_output(raw_output)
        if out_result.blocked:
            raise BlockedError(out_result)
        return out_result
