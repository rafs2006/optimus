"""Synthetic animated images for the frame-reading tests.

Every frame is drawn here with Pillow; no real image is used. A text frame has
a background colour that names its text in :data:`TEXTS`, so a stand-in for
Tesseract (:func:`fake_read_variants`) can tell which frame it was handed.
"""

from __future__ import annotations

import io
from typing import Any

import numpy as np
from PIL import Image, ImageDraw, ImageFont

from optimus.contracts.events import OcrFindings
from optimus.hashing.ocr_extract import analyze_image
from optimus.hashing.ocr_read import OcrRun
from optimus.hashing.qr_extract import extract_qr_urls
from optimus.services.detection.riskscan_findings import assess

#: Near-black, as the opening frame of a decoy animation.
BLANK = (12, 12, 12)
#: Background colour -> the text drawn on it.
TEXTS: dict[tuple[int, int, int], str] = {
    (255, 255, 255): "Claim your free Nitro at perplexity-claim.com",
    (255, 230, 200): "Claim your reward",
    (200, 230, 255): "Hello from the team",
    (230, 255, 200): "Lunch menu for Friday",
}
SCAM, MEDIUM, PLAIN, BENIGN = TEXTS

SIZE = (480, 160)


def frame(background: tuple[int, int, int], size: tuple[int, int] = SIZE) -> Image.Image:
    """One RGB frame: ``background``, with its text drawn on if it has one."""
    image = Image.new("RGB", size, background)
    text = TEXTS.get(background)
    if text:
        font = ImageFont.load_default(size=22)
        ImageDraw.Draw(image).text((12, size[1] // 2 - 14), text, fill=(0, 0, 0), font=font)
    return image


def animated(
    fmt: str,
    backgrounds: list[tuple[int, int, int]],
    durations: list[int],
    *,
    loop: int | None = 1,
    default_image: tuple[int, int, int] | None = None,
) -> bytes:
    """Encode the frames as an animated ``fmt`` (``WEBP``, ``GIF`` or ``PNG``)."""
    frames = [frame(bg) for bg in backgrounds]
    options: dict[str, Any] = {"save_all": True, "duration": durations}
    if loop is not None:
        options["loop"] = loop
    if fmt == "WEBP":
        options["lossless"] = True
    if default_image is not None:
        # Pillow's APNG writer does not count the default image in ``duration``.
        frames = [frame(default_image), *frames]
        options["default_image"] = True
    out = io.BytesIO()
    frames[0].save(out, fmt, append_images=frames[1:], **options)
    return out.getvalue()


def still(fmt: str, background: tuple[int, int, int] = SCAM) -> bytes:
    """One frame encoded as a still ``fmt``."""
    out = io.BytesIO()
    frame(background).save(out, fmt)
    return out.getvalue()


def text_of(img: np.ndarray) -> str:
    """The text whose background is closest to ``img``'s top-left pixel (BGR)."""
    b, g, r = (int(v) for v in img[0, 0][:3])
    best = min(TEXTS, key=lambda bg: (bg[0] - r) ** 2 + (bg[1] - g) ** 2 + (bg[2] - b) ** 2)
    if (best[0] - r) ** 2 + (best[1] - g) ** 2 + (best[2] - b) ** 2 > 300:
        return ""
    return TEXTS[best]


def fake_read_variants(
    img: np.ndarray, *, budget: float, started: float, run: OcrRun, clock: object = None
) -> str:
    """Stand-in for ``ocr_read.read_variants``: reads a frame's text by colour."""
    run.completed = 3
    run.outcome = "complete"
    return text_of(img)


def with_offscreen_frame(gif: bytes, offset: int, delay_cs: int = 500) -> bytes:
    """``gif`` with a 1x1 frame appended at ``(offset, offset)``, past its screen."""
    assert gif.endswith(b"\x3b")
    control = b"\x21\xf9\x04\x00" + delay_cs.to_bytes(2, "little") + b"\x00\x00"
    descriptor = b"\x2c" + b"".join(v.to_bytes(2, "little") for v in (offset, offset, 1, 1))
    pixel = b"\x02\x02\x44\x01\x00"  # LZW: clear, index 0, end
    return gif[:-1] + control + descriptor + b"\x00" + pixel + b"\x3b"


def first_frame_scan(data: bytes, timeout: float | None = None) -> OcrFindings | None:
    """What the scan gave before it read frames: the still path, on frame 0."""
    return assess(analyze_image(data, timeout=timeout), extract_qr_urls(data))


def later_frames(backgrounds: list[tuple[int, int, int]]) -> bytes:
    """A looping GIF: a short ``PLAIN`` frame 0, then ``backgrounds`` held 3, 2, 1 s."""
    durations = [3000, 2000, 1000][: len(backgrounds)]
    return animated("GIF", [PLAIN, *backgrounds], [500, *durations], loop=0)


_LEVEL_ORDER = ("none", "low", "medium", "high", "critical")


def rank(findings: OcrFindings | None) -> tuple[int, int]:
    """Risk level, then score: what "never weaker" compares."""
    if findings is None:
        return (0, 0)
    return (_LEVEL_ORDER.index(findings.risk_level), findings.risk_score)


def no_text(*_args: object, **_kwargs: object) -> str:
    """Stand-in for OCR that reads nothing."""
    return ""
