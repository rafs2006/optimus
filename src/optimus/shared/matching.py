"""Matching constants other services read."""

from __future__ import annotations

from optimus.contracts.events import OcrFindings

#: Default Hamming radius within which a whitelist entry exempts an image.
DEFAULT_WHITELIST_RADIUS = 8

#: Confidence an OCR/QR risk-scan finding carries, by risk level. Only these two
#: levels are acted on; anything lower leaves the verdict alone.
RISK_CONFIDENCE = {"high": 0.75, "critical": 0.9}


def risk_confidence(ocr: OcrFindings | None) -> float:
    """The confidence a risk-scan finding carries; 0.0 when there is none."""
    if ocr is None:
        return 0.0
    return RISK_CONFIDENCE.get(ocr.risk_level, 0.0)
