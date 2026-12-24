"""Image preprocessing and the Tesseract readers behind OCR.

Split from :mod:`optimus.hashing.ocr_extract`. ``extract_text`` in
:mod:`optimus.hashing.ocr_read` runs these readers over each preprocessing
variant within one time budget.
"""

from __future__ import annotations

import cv2
import numpy as np

# ---------------------------------------------------------------------------
# Image preprocessing
# ---------------------------------------------------------------------------

# The dimension every image is normalised to before OCR: large images are
# shrunk to it (bounding the work passed to each Tesseract invocation even for
# a valid but hostile image), and smaller ones are enlarged to it.  Enlarging
# matters as much as shrinking: scam posts are routinely collages of several
# UI screenshots tiled into one attachment, so the glyphs that carry the
# payload (the promo domain, the promo code) are only a handful of pixels tall
# in an image whose overall dimensions look perfectly adequate.  Tesseract
# reads those as noise at native scale and resolves them once upscaled.
_MAX_OCR_DIM = 1600

# Tolerance around _MAX_OCR_DIM within which normalisation is skipped entirely.
# Resizing an image whose longest edge is already 1590px to exactly 1600px is a
# full INTER_CUBIC pass over every pixel to buy a 0.6% scale change -- far too
# small to resolve a glyph that was unreadable before, so it is pure cost.
# Screenshots cluster on stock display widths, which puts a real share of real
# traffic just inside this band.
_OCR_DIM_DEADBAND = 32


def _preprocess_variants(img: np.ndarray) -> list[np.ndarray]:
    """Build 2-3 deterministic preprocessing variants for multi-pass OCR.

    Tesseract accuracy varies with image quality; running multiple
    variants and deduplicating the text catches more real content.
    """
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY) if img.ndim == 3 else img

    # Normalise toward _MAX_OCR_DIM in both directions. Shrinking uses INTER_AREA
    # (correct for decimation); enlarging uses INTER_CUBIC (smoother glyph edges,
    # which is what Tesseract keys on). Done on the grayscale image so the
    # interpolation cost is paid on one channel rather than three.
    h, w = gray.shape[:2]
    longest = max(h, w)
    if longest > 0 and abs(longest - _MAX_OCR_DIM) >= _OCR_DIM_DEADBAND:
        scale = _MAX_OCR_DIM / longest
        gray = cv2.resize(
            gray,
            (max(1, round(w * scale)), max(1, round(h * scale))),
            interpolation=cv2.INTER_AREA if scale < 1 else cv2.INTER_CUBIC,
        )

    variants: list[np.ndarray] = [gray]

    # CLAHE contrast enhancement — helps with low-contrast screenshots.
    clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))
    variants.append(clahe.apply(gray))

    # Otsu binary — helps with text on noisy/photo backgrounds.
    _, otsu = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    variants.append(otsu)

    return variants


# ---------------------------------------------------------------------------
# OCR with confidence filtering
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# OCR with confidence filtering
# ---------------------------------------------------------------------------

_MIN_CONFIDENCE = 50  # drop tokens below this confidence


def _ocr_confident_text(img: np.ndarray, *, timeout: float) -> str:
    """Run OCR with per-word confidence filtering via image_to_data."""
    import pytesseract

    data = pytesseract.image_to_data(
        img,
        output_type=pytesseract.Output.DICT,
        config="--oem 3 --psm 6",
        timeout=timeout,
    )
    lines: dict[int, list[str]] = {}
    for i, conf in enumerate(data["conf"]):
        if int(conf) >= _MIN_CONFIDENCE and data["text"][i].strip():
            line_num = data["line_num"][i]
            lines.setdefault(line_num, []).append(data["text"][i])
    return "\n".join(" ".join(words) for words in lines.values()).strip()


def _ocr_simple(img: np.ndarray, *, timeout: float) -> str:
    """Fallback: plain image_to_string without confidence data."""
    import pytesseract

    return str(pytesseract.image_to_string(img, config="--oem 3 --psm 11", timeout=timeout)).strip()
