"""Tests for the risk scan of animated images, frame by frame.

OCR is replaced by :func:`fake_read_variants`, which reads a frame's text off
its background colour, so no Tesseract binary is needed; QR decoding, URL
repair and scoring run for real. One test uses the real Tesseract when it is
installed, and the end-to-end child test uses a QR code, which OpenCV decodes
on its own.
"""

from __future__ import annotations

import io
import shutil

import cv2
import pytest
from PIL import Image

from optimus.contracts.events import OcrFindings
from optimus.hashing import ocr_extract, ocr_read
from optimus.hashing.qr_extract import extract_qr_urls
from optimus.services.detection import riskscan, riskscan_frames
from optimus.services.detection.riskscan_frames import DECOY_SIGNAL, scan_animation, with_decoy
from optimus.services.detection.riskscan_sandbox import scan_sandboxed
from tests.unit.animated_fixtures import (
    BENIGN,
    BLANK,
    MEDIUM,
    PLAIN,
    SCAM,
    animated,
    fake_read_variants,
    first_frame_scan,
    later_frames,
    no_text,
    rank,
    still,
)

FORMATS = ("WEBP", "GIF", "PNG")
LOOKALIKE = "https://perplexity-claim.com/pro"


@pytest.fixture
def fake_ocr(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ocr_read, "read_variants", fake_read_variants)
    monkeypatch.setattr(riskscan_frames, "read_variants", fake_read_variants)


# --- miss before, caught after -------------------------------------------------


@pytest.mark.usefixtures("fake_ocr")
@pytest.mark.parametrize("fmt", FORMATS)
def test_decoy_animation_was_missed_and_is_now_caught(fmt: str) -> None:
    data = animated(fmt, [BLANK, SCAM], [20, 60000])
    assert first_frame_scan(data) is None
    findings = riskscan.scan(data)
    assert findings is not None
    assert findings.risk_level in ("high", "critical")
    assert DECOY_SIGNAL in findings.signals
    assert "scam_phrase" in findings.signals


@pytest.mark.usefixtures("fake_ocr")
def test_apng_default_image_does_not_hide_the_animation() -> None:
    data = animated("PNG", [BLANK, SCAM], [20, 60000], default_image=BENIGN)
    findings = riskscan.scan(data)
    assert findings is not None
    assert "scam_phrase" in findings.signals


@pytest.mark.usefixtures("fake_ocr")
def test_apng_lure_as_the_only_animation_frame_is_caught() -> None:
    data = animated("PNG", [SCAM], [60000], loop=1, default_image=BENIGN)
    assert first_frame_scan(data) is None
    findings = riskscan.scan(data)
    assert findings is not None
    assert "scam_phrase" in findings.signals


@pytest.mark.usefixtures("fake_ocr")
@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(
    ("backgrounds", "durations"),
    [
        ([SCAM, PLAIN, BENIGN, PLAIN], [1000, 2000, 2000, 2000]),
        ([SCAM, BLANK, MEDIUM], [100, 20, 60000]),
        ([MEDIUM, SCAM, PLAIN, BENIGN, PLAIN], [100, 100, 3000, 3000, 3000]),
    ],
)
def test_animated_scan_never_scores_below_the_still_scan(
    fmt: str, backgrounds: list[tuple[int, int, int]], durations: list[int]
) -> None:
    data = animated(fmt, backgrounds, durations, loop=0)
    assert rank(riskscan.scan(data)) >= rank(first_frame_scan(data))


@pytest.mark.usefixtures("fake_ocr")
@pytest.mark.parametrize("fmt", FORMATS)
def test_held_frame_before_a_truncated_one_is_caught(fmt: str) -> None:
    two = animated(fmt, [BLANK, SCAM], [20, 60000])
    three = animated(fmt, [BLANK, SCAM, BENIGN], [20, 60000, 100])
    findings = riskscan.scan(three[: (len(two) + len(three)) // 2])
    assert findings is not None
    assert "scam_phrase" in findings.signals


def test_later_frames_over_the_qr_pixel_cap_get_no_qr_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only the first frame read gets a QR pass of unbounded cost."""
    calls: list[int] = []
    monkeypatch.setattr(riskscan_frames, "read_variants", fake_read_variants)
    monkeypatch.setattr(riskscan_frames, "_QR_LATER_MAX_PIXELS", 100)
    monkeypatch.setattr(riskscan_frames, "qr_from_image", lambda _img, **_k: calls.append(1) or [])
    scan_animation(later_frames([BENIGN, PLAIN, BENIGN]))
    assert calls == [1]


def _qr_frames(payload: str) -> bytes:
    code = cv2.QRCodeEncoder_create().encode(payload)
    code = cv2.copyMakeBorder(code, 8, 8, 8, 8, cv2.BORDER_CONSTANT, value=255)
    code = cv2.resize(code, (0, 0), fx=8, fy=8, interpolation=cv2.INTER_NEAREST)
    held = Image.fromarray(code).convert("RGB")
    flash = Image.new("RGB", held.size, BLANK)
    out = io.BytesIO()
    flash.save(out, "WEBP", save_all=True, append_images=[held], duration=[20, 60000], loop=1)
    return out.getvalue()


def test_qr_runs_on_the_chosen_frames(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ocr_read, "read_variants", no_text)
    monkeypatch.setattr(riskscan_frames, "read_variants", no_text)
    data = _qr_frames(LOOKALIKE)
    assert extract_qr_urls(data) == []
    findings = riskscan.scan(data)
    assert findings is not None
    assert findings.qr_urls == [LOOKALIKE]
    assert findings.risk_level == "high"


def test_child_reads_the_held_frame_end_to_end() -> None:
    """Through the real sandboxed child, with its memory and CPU limits."""
    findings = scan_sandboxed(_qr_frames(LOOKALIKE))
    assert findings is not None
    assert findings.qr_urls == [LOOKALIKE]
    assert DECOY_SIGNAL in findings.signals


@pytest.mark.skipif(shutil.which("tesseract") is None, reason="needs the tesseract binary")
def test_real_ocr_reads_the_held_frame() -> None:
    big = [Image.new("RGB", (960, 320), BLANK)]
    from tests.unit.animated_fixtures import frame

    big.append(frame(SCAM).resize((1440, 480)))
    big[0] = big[0].resize((1440, 480))
    out = io.BytesIO()
    big[0].save(out, "WEBP", save_all=True, append_images=big[1:], duration=[20, 60000], loop=1)
    data = out.getvalue()
    assert first_frame_scan(data) is None
    # A generous budget: this checks what is read, not how fast a busy host is.
    findings = riskscan.scan(data, timeout=60.0)
    assert findings is not None
    assert findings.risk_level in ("high", "critical")


# --- still images stay on today's path ----------------------------------------


@pytest.mark.usefixtures("fake_ocr")
@pytest.mark.parametrize("fmt", [*FORMATS, "JPEG"])
def test_still_image_never_enters_the_animated_path(
    fmt: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("still image entered the animated path")

    monkeypatch.setattr(riskscan, "scan_animation", _refuse)
    findings = riskscan.scan(still(fmt))
    if fmt != "JPEG":  # JPEG shifts the colour the stand-in reads text by
        assert findings is not None
        assert DECOY_SIGNAL not in findings.signals


# --- fallback ------------------------------------------------------------------


@pytest.mark.usefixtures("fake_ocr")
def test_corrupt_animation_falls_back_to_the_first_frame(monkeypatch: pytest.MonkeyPatch) -> None:
    data = animated("WEBP", [SCAM, BLANK], [60000, 20], loop=0)
    broken = data[:60] + bytes(len(data) - 60)
    calls: list[bytes] = []
    real = riskscan.analyze_image

    def _spy(image: bytes, **kwargs: object) -> dict[str, object]:
        calls.append(image)
        return real(image, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(riskscan, "analyze_image", _spy)
    assert scan_animation(broken) is None
    riskscan.scan(broken)
    assert calls == [broken]


@pytest.mark.usefixtures("fake_ocr")
def test_frame_that_fails_to_render_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(self: object) -> object:
        raise OSError("truncated frame")
        yield  # pragma: no cover

    monkeypatch.setattr(riskscan_frames.Animation, "frames", _boom)
    assert scan_animation(animated("GIF", [BLANK, SCAM], [20, 60000])) is None


@pytest.mark.usefixtures("fake_ocr")
def test_ocr_failure_on_a_frame_never_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    def _broken(*_args: object, **_kwargs: object) -> str:
        raise RuntimeError("tesseract died")

    monkeypatch.setattr(riskscan_frames, "read_variants", _broken)
    findings = riskscan.scan(animated("GIF", [BLANK, SCAM], [20, 60000]))
    assert findings is not None
    assert findings.signals == [DECOY_SIGNAL]


# --- strongest frame -----------------------------------------------------------


@pytest.mark.usefixtures("fake_ocr")
def test_card_shows_the_strongest_frame_only() -> None:
    data = animated("GIF", [BENIGN, PLAIN, MEDIUM], [5000, 5000, 5000], loop=0)
    result = scan_animation(data)
    assert result is not None
    assert result.findings is not None
    assert result.findings.signals == ["free_offer", "claim"]
    assert result.findings.risk_score == 3


# --- decoy signal --------------------------------------------------------------


@pytest.mark.usefixtures("fake_ocr")
def test_decoy_alone_stays_below_high() -> None:
    findings = riskscan.scan(animated("WEBP", [BLANK, BENIGN], [20, 60000]))
    assert findings is not None
    assert findings.signals == [DECOY_SIGNAL]
    assert findings.risk_level == "low"


@pytest.mark.usefixtures("fake_ocr")
def test_decoy_lifts_a_frame_that_has_text_signals() -> None:
    plain = riskscan.scan(animated("WEBP", [MEDIUM, BENIGN], [60000, 60000], loop=0))
    decoy = riskscan.scan(animated("WEBP", [BLANK, MEDIUM], [20, 60000], loop=0))
    assert plain is not None and decoy is not None
    assert (plain.risk_level, plain.risk_score) == ("medium", 3)
    assert (decoy.risk_level, decoy.risk_score) == ("high", 4)


def test_decoy_never_reaches_high_without_text() -> None:
    findings = with_decoy(None)
    assert findings.risk_level not in ("high", "critical")
    assert findings.signals == [DECOY_SIGNAL]


@pytest.mark.parametrize("score", range(0, 12))
def test_decoy_never_lifts_into_critical(score: int) -> None:
    level = ocr_extract.risk_level_for(score)
    lifted = with_decoy(OcrFindings(risk_level=level, risk_score=score, signals=["claim"]))
    assert DECOY_SIGNAL in lifted.signals
    if level != "critical":
        assert lifted.risk_level != "critical"
    assert lifted.risk_score - score in (0, 1)
