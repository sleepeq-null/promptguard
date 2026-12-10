"""Detector base class."""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..models import DetectorResult


class Detector(ABC):
    name: str = ""
    #: whether this detector makes sense on user input, model output, or both
    scans_input: bool = True
    scans_output: bool = True

    @abstractmethod
    def scan(self, text: str) -> DetectorResult:
        ...
