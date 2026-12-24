"""QR code extraction from images using OpenCV's built-in detector."""

from __future__ import annotations

import cv2
import numpy as np

from optimus.core.logging import get_logger

_log = get_logger(__name__)


def extract_qr_urls(image_bytes: bytes) -> list[str]:
    """Decode QR codes from raw image bytes. Returns decoded strings (URLs/text).

    Decode only -- the payload is never fetched, so a hostile QR (SSRF-style
    internal URL, javascript:, etc.) is inert text handed to the risk scorer.
    """
    try:
        arr = np.frombuffer(image_bytes, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is None:
            return []
        return qr_from_image(img)
    except Exception:
        _log.warning("qr_extract_failed", exc_info=True)
    return []


def qr_from_image(img: np.ndarray, *, single_threaded: bool = False) -> list[str]:
    """Decode QR codes from an already decoded BGR image. May raise.

    ``single_threaded`` runs OpenCV on one thread for this call, so that the
    CPU time it spends is no more than its wall time.
    """
    if not single_threaded:
        return _qr_from_image(img)
    threads = cv2.getNumThreads()
    cv2.setNumThreads(1)
    try:
        return _qr_from_image(img)
    finally:
        cv2.setNumThreads(threads)


def _qr_from_image(img: np.ndarray) -> list[str]:
    detector = cv2.QRCodeDetector()
    data, _points, _ = detector.detectAndDecode(img)
    if data:
        return [data]
    # Try multi-detect for images with several QR codes
    ok, decoded, _, _ = detector.detectAndDecodeMulti(img)
    if ok:
        return [d for d in decoded if d]
    return []
