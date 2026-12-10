"""promptguard: guardrails for LLM applications.

Wrap any LLM call with input and output checks:

    user input  -> input guards  -> (block / redact) -> LLM -> output guards -> safe output

Input guards catch prompt injection, jailbreak attempts, and PII or secrets a user
pastes in. Output guards catch PII leakage, policy violations, and malformed responses.
Everything is heuristic and deterministic — no model calls — so it is fast, free, and
testable, and serves as a first layer you combine with a model-based classifier.
"""

from .guard import Guard, GuardResult
from .models import Action, Detection, Severity

__version__ = "0.1.0"
__all__ = ["Guard", "GuardResult", "Action", "Detection", "Severity"]
