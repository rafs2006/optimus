"""OCR/QR risk scan: the second detection lane, for images no hash has seen.

Perceptual hashing only catches images we (or the global DB) have already
registered.  A brand-new scam image -- or a deliberately mutated variant far
enough outside the match radius -- sails through the hash lane.  This module
reads what the image *says* instead of what it *looks like*: Tesseract OCR
pulls the text, QR codes are decoded (never fetched), URLs are repaired from
defanging tricks (``hxxps://``, ``perplexity[.]com``), domains are checked
against lookalikes of official AI-company domains, and a weighted rule engine
scores the phishing signals.

The scan is advisory by design: the worker only ever escalates its result to
``AMBIGUOUS`` (mod queue, no action) -- an OCR heuristic must never delete,
ban, or store a hash on its own.  Zero trust: false positives land in front
of moderators, not on members.
"""

from __future__ import annotations

from optimus.contracts.events import OcrFindings
from optimus.hashing.frame_select import is_animated
from optimus.hashing.ocr_extract import analyze_image
from optimus.hashing.qr_extract import extract_qr_urls
from optimus.services.detection.riskscan_deadline import Deadline
from optimus.services.detection.riskscan_findings import assess
from optimus.services.detection.riskscan_frames import outranks, scan_animation, with_decoy

#: A still scan this strong is the answer: the later frames are not read.
_STILL_IS_ENOUGH = frozenset({"high", "critical"})


def scan(
    image_bytes: bytes, *, timeout: float | None = None, deadline: Deadline | None = None
) -> OcrFindings | None:
    """Run the full OCR + QR risk analysis on one image (blocking; run off-loop).

    ``timeout`` caps the OCR stage across all of its preprocessing variants;
    ``None`` uses the ocr_extract default. ``deadline`` is when the scan must
    be done, on the wall clock and on the process's CPU time, ``None`` for no
    limit; only the animated stage below is fitted to it.

    The image is scanned as a still first, exactly as for any image: OpenCV's
    decode (frame 0 of an animation), the full OCR budget, one QR pass. An
    animated GIF, WebP or APNG whose still scan stays below high is then
    scanned on the later frames a viewer sees, on a budget of its own and only
    while the deadline leaves room
    (:mod:`optimus.services.detection.riskscan_frames`). The result is the
    stronger of the two, so an animation never scores below its still scan.

    Returns ``None`` when there is nothing noteworthy: no text signals, no QR
    payloads, no lookalike domains.  Never raises -- every underlying stage
    already degrades to empty output on failure.
    """
    still = assess(analyze_image(image_bytes, timeout=timeout), extract_qr_urls(image_bytes))
    if not is_animated(image_bytes) or (still is not None and still.risk_level in _STILL_IS_ENOUGH):
        return still
    later = scan_animation(image_bytes, timeout=timeout, deadline=deadline)
    if later is None:
        return still
    best = later.findings if outranks(later.findings, still) else still
    return with_decoy(best) if later.decoy else best
