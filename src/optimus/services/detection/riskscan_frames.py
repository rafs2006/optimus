"""Stage two of an animated image's risk scan: the frames after the first.

The still-image scan decodes with OpenCV, which returns frame 0. An animation
that flashes a near-blank frame for 20 ms and then holds the real one scanned
as "nothing found". :func:`optimus.services.detection.riskscan.scan` therefore
scans frame 0 exactly as a still image first (stage one), and only when that
stays below high does it call :func:`scan_animation` for the frames a viewer
sees after it (stage two). Here those frames are chosen by
:mod:`optimus.hashing.frame_select` (shown longest, near-blank ones and frame 0
skipped, at most three) and each is read like a still image, on a budget of
its own:

* Time: stage two runs only when the scan's deadline leaves at least
  :data:`_STAGE_TWO_MIN_SECONDS`, which covers the survey, the render and a
  short read; without that room it is skipped and stage one's result stands.
  The deadline is on two clocks, wall time and the process's own CPU time
  (what ``RLIMIT_CPU`` counts), and the one with less left decides. No OCR
  share or QR pass is started that it cannot fit.
* OCR: one OCR budget, the same size as the still scan's, shared out over the
  frames, which come strongest claim first: that frame gets half, the rest
  share what is left, and a frame that finishes early leaves its time to the
  next. The scan stops after a frame that reaches high or critical.
* QR: the first frame read gets one QR pass. A further frame gets one only
  when it is at most :data:`_QR_LATER_MAX_PIXELS` and the QR time spent so far
  plus the last pass's time fits :data:`_QR_SECONDS`. These passes run on one
  OpenCV thread, so their CPU time is no more than their wall time, and
  against the deadline a pass is costed at :data:`_QR_SECONDS_PER_PIXEL`,
  above the worst measured (binary noise, 0.42 s per megapixel on one
  thread). Both are predictions, not limits, because a pass costs what its
  content costs; the pixel caps (24 MP work size, 4 MP for later frames) are
  what bound a pass.

The result is the strongest frame's findings, never a mix: text from one frame
and a link from another would add up to a co-occurrence bonus that no single
frame earns. Strongest is ordered by risk level, then score, then QR payload
count, then the frame shown longest. The caller compares it with stage one the
same way, so the animated scan never returns less than the still scan.

An animation that opens with near-blank frames flashed briefly and then holds a
frame adds the ``decoy_frame`` signal, worth one point: the weight of a weak
text signal. On its own it scores low, never high, so the structure alone
never queues a card; beside text signals it can lift a medium frame to high.
It never lifts a frame into critical, the bar at which a server's own-list
match is acted on without a moderator: there it is listed but adds no point.

Nothing here raises. When the animation cannot be read, no frame after frame 0
needs reading, or there is no room left, :func:`scan_animation` returns
``None`` and stage one's result stands.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

from optimus.contracts.events import OcrFindings
from optimus.core.logging import get_logger
from optimus.hashing.frame_select import Animation, read_animation
from optimus.hashing.ocr_extract import analyze_text, risk_level_for
from optimus.hashing.ocr_read import _OCR_TOTAL_TIMEOUT_SECONDS, OcrRun, read_variants
from optimus.hashing.qr_extract import qr_from_image
from optimus.services.detection.riskscan_deadline import Deadline
from optimus.services.detection.riskscan_findings import assess

_log = get_logger(__name__)

#: Signal added for near-blank opening frames flashed before a held frame.
DECOY_SIGNAL = "decoy_frame"
#: Points the decoy signal adds: a weak signal's weight, below the high bar.
DECOY_WEIGHT = 1
#: QR time across the frames after the first one's pass (see module docstring).
_QR_SECONDS = 6.0
#: Largest frame that gets a QR pass after the first frame read.
_QR_LATER_MAX_PIXELS = 4_000_000
#: What a QR pass is costed at against the deadline, on both of its clocks:
#: 0.45 s per megapixel. Stage two runs QR on one thread, so its CPU time is
#: its wall time; binary noise, the worst content measured, took 0.42 s/MP.
_QR_SECONDS_PER_PIXEL = 0.45e-6
#: Room stage two needs before it starts: the survey and the render may take
#: 3 s each plus one frame, and the first frame needs time for a read.
_STAGE_TWO_MIN_SECONDS = 10.0

_LEVELS = ("none", "low", "medium", "high", "critical")
_STOP_LEVELS = frozenset({"high", "critical"})


@dataclass(frozen=True, slots=True)
class AnimationScan:
    """The result of scanning an animation's frames after frame 0."""

    #: The strongest frame's findings, without the decoy signal.
    findings: OcrFindings | None
    #: Near-blank opening frames flashed before a long-held frame.
    decoy: bool


@dataclass(slots=True)
class _FrameResult:
    findings: OcrFindings | None
    #: Position in the animation's chosen order: 0 is the frame shown longest.
    rank: int


def scan_animation(
    image_bytes: bytes,
    *,
    timeout: float | None = None,
    deadline: Deadline | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> AnimationScan | None:
    """Scan the frames of the animation in ``image_bytes`` after frame 0.

    ``timeout`` is the OCR budget for these frames; ``deadline`` is when the
    whole scan must be done, on the wall clock and on the process's own CPU
    time, ``None`` for no limit. ``clock`` times the survey, the render and
    the OCR shares. ``None`` means stage one's result stands: no room before
    the deadline, the frames could not be read, or none needed reading (one
    frame, only near-blank ones after frame 0).
    """
    if deadline is not None and deadline.left() < _STAGE_TWO_MIN_SECONDS:
        _log.info("risk_scan_frames_skipped", seconds_left=round(deadline.left(), 1))
        return None
    try:
        animation = read_animation(image_bytes, clock=clock)
    except Exception as exc:
        _log.info("risk_scan_frames_unreadable", error=type(exc).__name__)
        return None
    if animation is None:
        return None
    if animation.cut_short is not None:
        _log.info("risk_scan_frames_cut_short", error=animation.cut_short)
    results = _scan_frames(animation, timeout=timeout, deadline=deadline, clock=clock)
    if not results:
        return None
    best = max(results, key=_strength)
    return AnimationScan(best.findings, animation.decoy)


def _scan_frames(
    animation: Animation,
    *,
    timeout: float | None,
    deadline: Deadline | None,
    clock: Callable[[], float],
) -> list[_FrameResult]:
    """Read each chosen frame within the OCR budget and the deadline."""
    budget = _OCR_TOTAL_TIMEOUT_SECONDS if timeout is None else timeout
    left = (deadline or Deadline()).left
    rank = {index: position for position, index in enumerate(animation.chosen)}
    results: list[_FrameResult] = []
    ocr_spent = qr_spent = last_qr = 0.0
    frames = animation.frames()
    while left() > 0:
        try:
            index, img = next(frames)
        except StopIteration:
            break
        except Exception as exc:
            # Keep what the earlier frames gave; with none, stage one stands.
            _log.info("risk_scan_frame_unreadable", error=type(exc).__name__)
            break
        pixels = img.shape[0] * img.shape[1]
        wants_qr = not results or (
            pixels <= _QR_LATER_MAX_PIXELS and qr_spent + last_qr <= _QR_SECONDS
        )
        qr_cost = pixels * _QR_SECONDS_PER_PIXEL if wants_qr else 0.0
        if qr_cost > left():
            # It will not fit: read the text with the time instead.
            wants_qr, qr_cost = False, 0.0
        share = min(
            _ocr_share(budget - ocr_spent, left=len(rank) - len(results), first=not results),
            left() - qr_cost,
        )
        started = clock()
        text = ""
        if share > 0:
            try:
                text = read_variants(img, budget=share, started=started, run=OcrRun(), clock=clock)
            except Exception:
                text = ""
        ocr_spent += clock() - started
        qr: list[str] = []
        if wants_qr and qr_cost <= left():
            qr_started = clock()
            try:
                qr = qr_from_image(img, single_threaded=True)
            except Exception:
                qr = []
            last_qr = clock() - qr_started
            qr_spent += last_qr
        del img
        findings = assess(analyze_text(text), qr)
        results.append(_FrameResult(findings, rank[index]))
        if findings is not None and findings.risk_level in _STOP_LEVELS:
            break
    frames.close()
    _log.info(
        "risk_scan_frames_read",
        frames=len(results),
        ocr_seconds=round(ocr_spent, 2),
        qr_seconds=round(qr_spent, 2),
    )
    return results


def _ocr_share(remaining: float, *, left: int, first: bool) -> float:
    """OCR time for the next frame: half for the strongest claim, then even shares."""
    if first and left > 1:
        return remaining / 2
    return remaining / left


def outranks(findings: OcrFindings | None, other: OcrFindings | None) -> bool:
    """Whether ``findings`` is strictly stronger than ``other``; a tie is not."""
    return _weight(findings) > _weight(other)


def _strength(result: _FrameResult) -> tuple[int, int, int, int]:
    """Sort key for the strongest frame (see the module docstring)."""
    return (*_weight(result.findings), -result.rank)


def _weight(findings: OcrFindings | None) -> tuple[int, int, int]:
    if findings is None:
        return (-1, 0, 0)
    return (_level_rank(findings.risk_level), findings.risk_score, len(findings.qr_urls))


def with_decoy(findings: OcrFindings | None) -> OcrFindings:
    """``findings`` with the decoy signal added and scored."""
    if findings is None:
        return OcrFindings(
            risk_level=risk_level_for(DECOY_WEIGHT),
            risk_score=DECOY_WEIGHT,
            signals=[DECOY_SIGNAL],
        )
    score = findings.risk_score + DECOY_WEIGHT
    if risk_level_for(score) == "critical":
        # Critical is the auto-act bar: frame timing alone never crosses it.
        score = findings.risk_score
    level = max(findings.risk_level, risk_level_for(score), key=_level_rank)
    return findings.model_copy(
        update={
            "risk_level": level,
            "risk_score": score,
            "signals": [*findings.signals, DECOY_SIGNAL],
        }
    )


def _level_rank(level: str) -> int:
    return _LEVELS.index(level) if level in _LEVELS else 0
