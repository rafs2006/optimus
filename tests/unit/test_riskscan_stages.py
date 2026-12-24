"""Tests for the two stages of an animated image's risk scan, and their budgets.

Stage one scans frame 0 exactly as a still image; stage two reads the later
frames on a budget of its own, inside the scan's deadline. OCR is replaced by
stand-ins that read a frame's text off its background colour (one only with
the still scan's whole budget), except in the test that uses the real
Tesseract when it is installed; QR decoding and scoring run for real.
"""

from __future__ import annotations

import io
import shutil

import cv2
import numpy as np
import pytest
from PIL import Image
from prometheus_client import REGISTRY

from optimus.hashing import ocr_extract, ocr_read
from optimus.services.detection import riskscan, riskscan_frames
from optimus.services.detection.riskscan_deadline import Deadline
from optimus.services.detection.riskscan_frames import scan_animation
from tests.unit.animated_fixtures import (
    BENIGN,
    BLANK,
    MEDIUM,
    PLAIN,
    SCAM,
    SIZE,
    animated,
    fake_read_variants,
    first_frame_scan,
    later_frames,
    no_text,
    rank,
)

LOOKALIKE = "https://perplexity-claim.com/pro"


@pytest.fixture
def fake_ocr(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ocr_read, "read_variants", fake_read_variants)
    monkeypatch.setattr(riskscan_frames, "read_variants", fake_read_variants)


def _ocr_runs() -> float:
    return sum(
        REGISTRY.get_sample_value("optimus_ocr_outcome_total", {"outcome": outcome}) or 0.0
        for outcome in ("complete", "budget_exhausted", "decode_failed", "error")
    )


# --- stage one: frame 0 exactly as the still scan reads it ---------------------


def _qr_gif(payload: str, size: tuple[int, int]) -> bytes:
    """A looping GIF: ``payload`` as a QR code on frame 0 (1 s), then three
    harmless frames held 2 s each, all at ``size``."""
    code = cv2.QRCodeEncoder_create().encode(payload)
    side = min(size) - 64
    code = cv2.resize(code, (side, side), interpolation=cv2.INTER_NEAREST)
    canvas = np.full((size[1], size[0]), 255, np.uint8)
    canvas[32 : 32 + side, 32 : 32 + side] = code
    frames = [Image.fromarray(canvas).convert("RGB")]
    frames += [Image.new("RGB", size, colour) for colour in (PLAIN, BENIGN, PLAIN)]
    out = io.BytesIO()
    frames[0].save(
        out,
        "GIF",
        save_all=True,
        append_images=frames[1:],
        duration=[1000, 2000, 2000, 2000],
        loop=0,
    )
    return out.getvalue()


def test_qr_on_a_large_frame_zero_is_read_as_the_still_scan_reads_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """4.8 MP, over the later-frame QR cap: frame 0 still gets its full QR pass."""
    monkeypatch.setattr(ocr_read, "read_variants", no_text)
    monkeypatch.setattr(riskscan_frames, "read_variants", no_text)
    data = _qr_gif(LOOKALIKE, (2400, 2000))
    still_scan = first_frame_scan(data)
    assert still_scan is not None
    assert still_scan.qr_urls == [LOOKALIKE]
    findings = riskscan.scan(data)
    assert findings is not None
    assert findings.qr_urls == [LOOKALIKE]
    assert rank(findings) >= rank(still_scan)


def _needs_the_full_budget(
    img: np.ndarray, *, budget: float, started: float, run: object, **_: object
) -> str:
    """OCR that reads a frame's text only with the still scan's whole budget."""
    if budget < ocr_read._OCR_TOTAL_TIMEOUT_SECONDS:
        return ""
    return fake_read_variants(img, budget=budget, started=started, run=run)  # type: ignore[arg-type]


def test_text_on_frame_zero_gets_the_full_ocr_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """Scam text on a short frame 0, then three longer harmless frames."""
    monkeypatch.setattr(ocr_read, "read_variants", _needs_the_full_budget)
    monkeypatch.setattr(riskscan_frames, "read_variants", _needs_the_full_budget)
    data = animated("GIF", [SCAM, PLAIN, BENIGN, PLAIN], [1000, 2000, 2000, 2000], loop=0)
    still_scan = first_frame_scan(data)
    assert still_scan is not None
    assert still_scan.risk_level in ("high", "critical")
    assert riskscan.scan(data) == still_scan


@pytest.mark.skipif(shutil.which("tesseract") is None, reason="needs the tesseract binary")
def test_real_ocr_reads_text_on_frame_zero_like_the_still_scan() -> None:
    """Low-contrast dark-mode text on frame 0: only the later OCR variants read it."""
    from PIL import ImageDraw, ImageFont

    from tests.unit.animated_fixtures import TEXTS, frame

    size = (1440, 480)
    dark = Image.new("RGB", size, (40, 40, 46))
    font = ImageFont.load_default(size=66)
    ImageDraw.Draw(dark).text((36, 200), TEXTS[SCAM], fill=(78, 78, 86), font=font)
    frames = [dark, *(frame(c).resize(size) for c in (PLAIN, BENIGN, PLAIN))]
    out = io.BytesIO()
    frames[0].save(
        out,
        "GIF",
        save_all=True,
        append_images=frames[1:],
        duration=[1000, 2000, 2000, 2000],
        loop=0,
    )
    data = out.getvalue()
    # Generous budgets: this checks what is read, not how fast a busy host is.
    still_scan = first_frame_scan(data, timeout=60.0)
    assert still_scan is not None
    assert rank(riskscan.scan(data, timeout=60.0)) >= rank(still_scan)


def test_stage_one_gets_the_full_budget_and_runs_first(monkeypatch: pytest.MonkeyPatch) -> None:
    """Whatever the deadline, frame 0 is scanned as a still, budget untouched."""
    calls: list[tuple[str, object]] = []

    def _still(image: bytes, *, timeout: float | None = None) -> dict[str, object]:
        calls.append(("ocr", timeout))
        return ocr_extract.analyze_text("")

    def _qr(image: bytes) -> list[str]:
        calls.append(("qr", len(image)))
        return []

    def _later(image: bytes, **kwargs: object) -> None:
        calls.append(("later", kwargs["deadline"]))

    monkeypatch.setattr(riskscan, "analyze_image", _still)
    monkeypatch.setattr(riskscan, "extract_qr_urls", _qr)
    monkeypatch.setattr(riskscan, "scan_animation", _later)
    data = animated("GIF", [BLANK, SCAM], [20, 60000])
    spent = Deadline(wall=-100.0)
    assert riskscan.scan(data, timeout=8.0, deadline=spent) is None
    assert calls == [("ocr", 8.0), ("qr", len(data)), ("later", spent)]


@pytest.mark.usefixtures("fake_ocr")
def test_high_still_scan_reads_nolater_frames(monkeypatch: pytest.MonkeyPatch) -> None:
    def _refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("later frames read after a high still scan")

    monkeypatch.setattr(riskscan, "scan_animation", _refuse)
    data = animated("GIF", [SCAM, MEDIUM], [100, 60000], loop=0)
    findings = riskscan.scan(data)
    assert findings == first_frame_scan(data)
    assert findings is not None and findings.risk_level in ("high", "critical")


@pytest.mark.usefixtures("fake_ocr")
def test_tie_keeps_the_still_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    data = animated("GIF", [MEDIUM, MEDIUM], [60000, 60000], loop=0)
    assert riskscan.scan(data) == first_frame_scan(data)


# --- stage two: the deadline ----------------------------------------------------


def test_stage_two_never_starts_without_room(monkeypatch: pytest.MonkeyPatch) -> None:
    def _refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("survey started without room")

    monkeypatch.setattr(riskscan_frames, "read_animation", _refuse)
    room = riskscan_frames._STAGE_TWO_MIN_SECONDS
    data = later_frames([SCAM])
    short_wall = Deadline(wall=100.0 + room - 0.01, wall_clock=lambda: 100.0)
    assert scan_animation(data, deadline=short_wall) is None
    short_cpu = Deadline(cpu=7.0 + room - 0.01, cpu_clock=lambda: 7.0)
    assert scan_animation(data, deadline=short_cpu) is None


@pytest.mark.usefixtures("fake_ocr")
def test_stage_two_starts_with_room() -> None:
    room = riskscan_frames._STAGE_TWO_MIN_SECONDS
    deadline = Deadline(
        wall=100.0 + room, wall_clock=lambda: 100.0, cpu=room, cpu_clock=lambda: 0.0
    )
    result = scan_animation(later_frames([SCAM]), deadline=deadline)
    assert result is not None
    assert result.findings is not None


def test_no_ocr_or_qr_runs_past_the_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    """An OCR budget larger than the time left is cut to the deadline, less the
    frame's QR cost, and the QR pass then fits."""
    budgets, clock = _budget_recorder(monkeypatch, spend=None)
    qr_cost = SIZE[0] * SIZE[1] * riskscan_frames._QR_SECONDS_PER_PIXEL

    def _qr(_img: np.ndarray, **_: object) -> list[str]:
        clock.now += qr_cost
        return []

    monkeypatch.setattr(riskscan_frames, "qr_from_image", _qr)
    room = riskscan_frames._STAGE_TWO_MIN_SECONDS + 1.0
    deadline = Deadline(wall=room, wall_clock=clock.monotonic)
    data = later_frames([BENIGN, PLAIN, BENIGN])
    scan_animation(data, timeout=60.0, deadline=deadline, clock=clock.monotonic)
    assert budgets == pytest.approx([room - qr_cost])
    assert clock.now == pytest.approx(room)


def test_qr_pass_the_cpu_limit_cannot_fit_is_not_started(monkeypatch: pytest.MonkeyPatch) -> None:
    """Wall time to spare, but the process's own CPU time would run out."""
    budgets, clock = _budget_recorder(monkeypatch, spend=0.0)
    qr: list[int] = []
    monkeypatch.setattr(riskscan_frames, "qr_from_image", lambda *_a, **_k: qr.append(1) or [])
    room = riskscan_frames._STAGE_TWO_MIN_SECONDS + 1.0
    monkeypatch.setattr(
        riskscan_frames, "_QR_SECONDS_PER_PIXEL", (room + 1.0) / (SIZE[0] * SIZE[1])
    )
    deadline = Deadline(cpu=room, cpu_clock=lambda: 0.0)
    data = later_frames([BENIGN, PLAIN, BENIGN])
    scan_animation(data, timeout=6.0, deadline=deadline, clock=clock.monotonic)
    assert qr == []
    assert len(budgets) == 3  # the text is still read


def test_stage_two_qr_runs_on_one_thread(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[object] = []
    monkeypatch.setattr(riskscan_frames, "read_variants", fake_read_variants)
    monkeypatch.setattr(
        riskscan_frames, "qr_from_image", lambda _img, **kwargs: seen.append(kwargs) or []
    )
    scan_animation(later_frames([BENIGN]))
    assert seen == [{"single_threaded": True}]


# --- budgets -------------------------------------------------------------------


class _Clock:
    """A ``time`` stand-in whose clock only moves when OCR spends time."""

    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now


def _budget_recorder(
    monkeypatch: pytest.MonkeyPatch, *, spend: float | None
) -> tuple[list[float], _Clock]:
    """Record each frame's OCR budget; OCR spends ``spend`` of it (all if None).

    Pass the returned clock's ``monotonic`` to :func:`scan_animation`.
    """
    clock = _Clock()
    budgets: list[float] = []

    def _record(img: np.ndarray, *, budget: float, started: float, run: object, **_: object) -> str:
        budgets.append(budget)
        clock.now += budget if spend is None else spend
        return fake_read_variants(img, budget=budget, started=started, run=run)  # type: ignore[arg-type]

    monkeypatch.setattr(riskscan_frames, "read_variants", _record)
    return budgets, clock


def test_ocr_budget_is_shared_out_over_the_frames(monkeypatch: pytest.MonkeyPatch) -> None:
    """The strongest claim, read first, gets half; the rest share what is left."""
    budgets, clock = _budget_recorder(monkeypatch, spend=None)
    scan_animation(later_frames([BENIGN, PLAIN, BENIGN]), timeout=6.0, clock=clock.monotonic)
    assert budgets == pytest.approx([3.0, 1.5, 1.5])
    assert sum(budgets) == pytest.approx(6.0)


def test_time_a_frame_leaves_unused_goes_to_the_next(monkeypatch: pytest.MonkeyPatch) -> None:
    budgets, clock = _budget_recorder(monkeypatch, spend=0.5)
    scan_animation(later_frames([BENIGN, PLAIN, BENIGN]), timeout=6.0, clock=clock.monotonic)
    assert budgets == pytest.approx([3.0, 2.75, 5.0])


def test_spent_budget_leaves_later_frames_no_ocr(monkeypatch: pytest.MonkeyPatch) -> None:
    budgets, clock = _budget_recorder(monkeypatch, spend=7.0)
    scan_animation(later_frames([BENIGN, PLAIN, BENIGN]), timeout=6.0, clock=clock.monotonic)
    assert budgets == pytest.approx([3.0])


def test_scan_stops_after_a_high_frame(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []

    def _record(img: np.ndarray, **kwargs: object) -> str:
        calls.append(1)
        return fake_read_variants(img, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(riskscan_frames, "read_variants", _record)
    scan_animation(later_frames([SCAM, PLAIN, BENIGN]))
    assert calls == [1]


@pytest.mark.usefixtures("fake_ocr")
def test_qr_on_later_frames_stops_once_its_time_is_spent(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []
    monkeypatch.setattr(riskscan_frames, "_QR_SECONDS", -1.0)
    monkeypatch.setattr(riskscan_frames, "qr_from_image", lambda _img, **_k: calls.append(1) or [])
    scan_animation(later_frames([BENIGN, PLAIN, BENIGN]))
    assert calls == [1]


@pytest.mark.usefixtures("fake_ocr")
def test_one_ocr_run_is_recorded_per_image() -> None:
    """The child reports exactly one OCR run, stage one's; later frames add none."""
    before = _ocr_runs()
    riskscan.scan(later_frames([BENIGN, PLAIN, BENIGN]))
    assert _ocr_runs() == before + 1
