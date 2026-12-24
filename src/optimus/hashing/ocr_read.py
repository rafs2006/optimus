"""OCR over one decoded image: the preprocessing variants within one time budget.

Split from :mod:`optimus.hashing.ocr_extract`, which keeps the text rules and
re-exports :func:`extract_text`; the animated-image scan calls
:func:`read_variants` once per chosen frame.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

import cv2
import numpy as np

from optimus.hashing.ocr_metrics import record_ocr_run
from optimus.hashing.ocr_tesseract import _ocr_confident_text, _ocr_simple, _preprocess_variants

# Wall-clock budget shared by *all* preprocessing variants of one image. It has
# to accommodate the whole set: a single variant of a 1600px image costs ~2.5s,
# so a budget that only covers one pass silently truncates the multi-pass
# design -- the first variant consumes it and the CLAHE/Otsu passes, which are
# the ones that rescue low-contrast dark-mode screenshots, never run at all.
_OCR_TOTAL_TIMEOUT_SECONDS = 8.0


@dataclass(slots=True)
class OcrRun:
    """What one OCR extraction did, for :func:`record_ocr_run`."""

    completed: int = 0
    outcome: str = "error"


def extract_text(image_bytes: bytes, *, timeout: float | None = None) -> str:
    """Extract text from an image via multi-pass Tesseract OCR.

    Runs 2-3 preprocessing variants, deduplicates results, and filters
    low-confidence tokens. Returns empty on any failure.

    ``timeout`` is the total budget across every variant, defaulting to
    :data:`_OCR_TOTAL_TIMEOUT_SECONDS`.
    """
    budget = _OCR_TOTAL_TIMEOUT_SECONDS if timeout is None else timeout
    started = time.monotonic()
    run = OcrRun()
    try:
        arr = np.frombuffer(image_bytes, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is None:
            run.outcome = "decode_failed"
            return ""
        return read_variants(img, budget=budget, started=started, run=run)
    except Exception:
        # Kept broad deliberately: this lane must never fail a detection. The
        # counter is what makes that silence observable.
        return ""
    finally:
        # In a finally so the swallowed-exception and decode-failure paths are
        # counted too -- those are exactly the failures that were invisible.
        record_ocr_run(
            seconds=time.monotonic() - started, variants=run.completed, outcome=run.outcome
        )


def read_variants(
    img: np.ndarray,
    *,
    budget: float,
    started: float,
    run: OcrRun,
    clock: Callable[[], float] | None = None,
) -> str:
    """OCR every preprocessing variant of decoded ``img`` until ``budget`` is spent.

    ``budget`` counts from ``started`` on ``clock`` (``time.monotonic`` when
    ``None``); ``run`` is updated as variants finish and is not recorded here.
    May raise: callers swallow and count failures.
    """
    now = time.monotonic if clock is None else clock
    variants = _preprocess_variants(img)
    seen: set[str] = set()
    combined: list[str] = []
    run.outcome = "complete"
    for v in variants:
        remaining = budget - (now() - started)
        if remaining <= 0:
            run.outcome = "budget_exhausted"
            break
        try:
            text = _ocr_confident_text(v, timeout=remaining)
        except Exception:
            remaining = budget - (now() - started)
            if remaining <= 0:
                run.outcome = "budget_exhausted"
                break
            text = _ocr_simple(v, timeout=remaining)
        run.completed += 1
        if text and text not in seen:
            seen.add(text)
            combined.append(text)
    return "\n".join(combined).strip()
