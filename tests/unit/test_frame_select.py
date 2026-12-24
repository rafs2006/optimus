"""Tests for choosing the frames of an animation a viewer sees."""

from __future__ import annotations

import io
import itertools
import time

import pytest
from PIL import Image

from optimus.hashing import frame_select
from optimus.hashing.frame_select import is_animated, read_animation
from tests.unit.animated_fixtures import (
    BENIGN,
    BLANK,
    MEDIUM,
    PLAIN,
    SCAM,
    SIZE,
    animated,
    frame,
    still,
    text_of,
    with_offscreen_frame,
)

FORMATS = ("WEBP", "GIF", "PNG")


# --- header sniff --------------------------------------------------------------


@pytest.mark.parametrize("fmt", FORMATS)
def test_two_frame_animation_is_animated(fmt: str) -> None:
    assert is_animated(animated(fmt, [BLANK, SCAM], [20, 60000]))


@pytest.mark.parametrize("fmt", [*FORMATS, "JPEG", "BMP"])
def test_still_image_is_not_animated(fmt: str) -> None:
    assert not is_animated(still(fmt))


@pytest.mark.parametrize(
    "data", [b"", b"GIF89a", b"RIFF\0\0\0\0WEBPVP8X", b"\x89PNG\r\n\x1a\n", b"junk"]
)
def test_truncated_or_unknown_headers_are_not_animated(data: bytes) -> None:
    assert not is_animated(data)


def test_gif_walk_past_its_bound_counts_as_possibly_animated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Padding a still GIF with sub-blocks cannot push it past the sniff."""
    data = still("GIF")
    assert not is_animated(data)
    monkeypatch.setattr(frame_select, "_GIF_WALK_STEPS", 1)
    assert is_animated(data)


def test_png_walk_past_its_bound_counts_as_possibly_animated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data = still("PNG")
    monkeypatch.setattr(frame_select, "_PNG_WALK_CHUNKS", 1)
    assert is_animated(data)


def test_sniff_imports_nothing_for_a_still_image() -> None:
    """The header read must not load Pillow: still images stay on today's path."""
    import subprocess
    import sys

    code = (
        "import sys; from optimus.hashing.frame_select import is_animated;"
        "assert not is_animated(sys.stdin.buffer.read());"
        "print('PIL' in sys.modules)"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], input=still("PNG"), capture_output=True, check=True
    )
    assert out.stdout.strip() == b"False"


# --- frame choice --------------------------------------------------------------


@pytest.mark.parametrize("fmt", FORMATS)
def test_decoy_animation_chooses_the_held_frame(fmt: str) -> None:
    animation = read_animation(animated(fmt, [BLANK, SCAM], [20, 60000]))
    assert animation is not None
    assert animation.chosen == (1,)
    assert animation.decoy
    assert [text_of(img) for _, img in animation.frames()] == [frame_text(SCAM)]


def frame_text(background: tuple[int, int, int]) -> str:
    import numpy as np

    rgb = np.asarray(frame(background))
    return text_of(np.ascontiguousarray(rgb[:, :, ::-1]))


def test_apng_default_image_outside_the_animation_is_skipped() -> None:
    """The default image is what a still decoder shows; a viewer never sees it."""
    data = animated("PNG", [BLANK, SCAM], [20, 60000], default_image=MEDIUM)
    animation = read_animation(data)
    assert animation is not None
    texts = [text_of(img) for _, img in animation.frames()]
    assert texts == [frame_text(SCAM)]


def test_apng_whose_only_animation_frame_follows_the_default_image() -> None:
    """One animation frame is enough when the still decoder shows the other image."""
    data = animated("PNG", [SCAM], [60000], default_image=BENIGN)
    image = Image.open(io.BytesIO(data))
    seen, _, _ = frame_select._survey(image, 1, image.size, time.monotonic)
    assert [frame.shown_ms for frame in seen] == [60000]
    animation = read_animation(data)
    assert animation is not None
    assert [text_of(img) for _, img in animation.frames()] == [frame_text(SCAM)]


def test_apng_with_one_frame_and_no_separate_default_image_stays_still() -> None:
    """Without a separate default image, one frame is what the still path reads."""
    data = animated("PNG", [SCAM], [60000])
    assert read_animation(data) is None


def test_non_looping_animation_ends_on_its_last_frame() -> None:
    """Played once, the last frame stays on screen, however short its delay."""
    data = animated("GIF", [MEDIUM, PLAIN, BENIGN, SCAM], [5000, 4000, 3000, 50], loop=None)
    animation = read_animation(data)
    assert animation is not None
    assert animation.chosen[0] == 3


def test_looping_animation_chooses_the_longest_frames() -> None:
    backgrounds = [MEDIUM, PLAIN, BENIGN, SCAM, PLAIN]
    data = animated("GIF", backgrounds, [5000, 4000, 3000, 50, 2000], loop=0)
    animation = read_animation(data)
    assert animation is not None
    assert animation.chosen == (1, 2, 4)


def test_equal_frames_are_sampled_across_the_animation() -> None:
    backgrounds = [MEDIUM, PLAIN, BENIGN, SCAM] * 3
    animation = read_animation(animated("GIF", backgrounds, [100] * 12, loop=0))
    assert animation is not None
    assert animation.chosen == (1, 6, 11)


def test_frame_count_is_capped() -> None:
    backgrounds = [MEDIUM, PLAIN, BENIGN, SCAM] * 5
    animation = read_animation(animated("WEBP", backgrounds, list(range(100, 2100, 100)), loop=0))
    assert animation is not None
    assert len(animation.chosen) == frame_select.MAX_FRAMES
    assert len(list(animation.frames())) == frame_select.MAX_FRAMES


def test_survey_stops_at_its_frame_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(frame_select, "_MAX_SURVEY_FRAMES", 4)
    backgrounds = [MEDIUM, PLAIN, BENIGN, SCAM] * 5
    animation = read_animation(animated("GIF", backgrounds, list(range(100, 2100, 100)), loop=0))
    assert animation is not None
    assert max(animation.chosen) <= 3


def test_survey_stops_at_its_time_limit() -> None:
    """A slow file is cut off by the clock, not read to the end."""
    ticks = itertools.count(step=1.0)
    backgrounds = [MEDIUM, PLAIN, BENIGN, SCAM] * 50
    data = animated("GIF", backgrounds, [100] * 200, loop=0)
    animation = read_animation(data, clock=lambda: float(next(ticks)))
    assert animation is not None
    # One tick per surveyed frame: the 3 s survey sees four frames, not 200.
    assert max(animation.chosen) < 5


def test_render_stops_once_its_time_is_spent(monkeypatch: pytest.MonkeyPatch) -> None:
    data = animated("GIF", [MEDIUM, PLAIN, BENIGN], [3000, 2000, 1000], loop=0)
    animation = read_animation(data)
    assert animation is not None
    monkeypatch.setattr(frame_select, "_RENDER_SECONDS", -1.0)
    assert list(animation.frames()) == []


def test_frames_come_out_strongest_claim_first() -> None:
    data = animated("GIF", [BENIGN, PLAIN, MEDIUM, SCAM], [500, 1000, 2000, 3000], loop=0)
    animation = read_animation(data)
    assert animation is not None
    assert animation.chosen == (3, 2, 1)
    assert [index for index, _ in animation.frames()] == [3, 2, 1]


def test_render_time_counts_decoding_only() -> None:
    """Time the caller spends between frames must not push later frames out."""
    now = [0.0]
    data = animated("GIF", [BENIGN, PLAIN, MEDIUM, SCAM], [500, 1000, 2000, 3000], loop=0)
    animation = read_animation(data, clock=lambda: now[0])
    assert animation is not None
    rendered = []
    for index, _ in animation.frames():
        rendered.append(index)
        now[0] += 60.0  # OCR and QR on this frame, far past the render time
    assert rendered == [3, 2, 1]


def test_lure_after_hundreds_of_short_frames_is_found() -> None:
    """The survey is bounded by its deadline, not a count a filler run exceeds."""
    backgrounds = [PLAIN, BENIGN] * 300 + [SCAM]
    data = animated("GIF", backgrounds, [100] * 600 + [60000], loop=0)
    animation = read_animation(data)
    assert animation is not None
    assert animation.chosen[0] == 600


@pytest.mark.parametrize("fmt", FORMATS)
def test_frame_zero_is_left_to_the_still_scan(fmt: str) -> None:
    """The caller has scanned frame 0 as a still; the slots go to later frames."""
    data = animated(fmt, [SCAM, PLAIN, BENIGN, PLAIN], [60000, 2000, 2000, 2000], loop=0)
    animation = read_animation(data)
    assert animation is not None
    assert animation.chosen == (1, 2, 3)


def test_animation_with_nothing_after_frame_zero_chooses_nothing() -> None:
    assert read_animation(animated("GIF", [SCAM, BLANK], [60000, 20], loop=0)) is None


def truncated_in_third_frame(fmt: str) -> bytes:
    """A decoy and its held frame, then a third frame cut off halfway."""
    two = animated(fmt, [BLANK, SCAM], [20, 60000])
    three = animated(fmt, [BLANK, SCAM, BENIGN], [20, 60000, 100])
    return three[: (len(two) + len(three)) // 2]


@pytest.mark.parametrize("fmt", FORMATS)
def test_an_unreadable_later_frame_ends_the_survey(fmt: str) -> None:
    animation = read_animation(truncated_in_third_frame(fmt))
    assert animation is not None
    assert animation.cut_short is not None
    assert [text_of(img) for _, img in animation.frames()] == [frame_text(SCAM)]


def test_whole_webp_is_opened_as_it_is() -> None:
    data = animated("WEBP", [BLANK, SCAM], [20, 60000])
    assert frame_select._whole_webp_chunks(data) is data
    assert frame_select._whole_webp_chunks(b"GIF89a") == b"GIF89a"


def test_truncated_webp_is_cut_back_to_whole_chunks() -> None:
    whole = frame_select._whole_webp_chunks(truncated_in_third_frame("WEBP"))
    assert int.from_bytes(whole[4:8], "little") + 8 == len(whole)
    assert Image.open(io.BytesIO(whole)).n_frames == 2


@pytest.mark.parametrize("offset", [3000, 7000])
def test_gif_frame_past_the_screen_does_not_pad_the_others(offset: int) -> None:
    """Pillow grows its canvas for such a frame and keeps it; a browser clips it.

    At 3000 the grown canvas fits the size cap and is clipped back; at 7000 it
    would not, and the survey stops before decoding it.
    """
    gif = animated("GIF", [PLAIN, SCAM], [5000, 5000], loop=0)
    data = with_offscreen_frame(gif, offset)
    animation = read_animation(data)
    assert animation is not None
    rendered = list(animation.frames())
    assert rendered
    assert all(img.shape[:2] == (SIZE[1], SIZE[0]) for _, img in rendered)
    assert frame_text(SCAM) in [text_of(img) for _, img in rendered]
    grown = (offset + 1) ** 2
    assert (animation.cut_short is not None) == (grown > frame_select._MAX_CANVAS_PIXELS)


def test_frames_over_the_working_size_are_scaled_down(monkeypatch: pytest.MonkeyPatch) -> None:
    """Up to the cap the animation is read, rendered no larger than the working size."""
    monkeypatch.setattr(frame_select, "_WORK_PIXELS", SIZE[0] * SIZE[1] // 4)
    animation = read_animation(animated("GIF", [BLANK, SCAM], [20, 60000]))
    assert animation is not None
    ((_, img),) = animation.frames()
    assert img.shape[:2] == (SIZE[1] // 2, SIZE[0] // 2)
    assert text_of(img) == frame_text(SCAM)


def test_canvas_over_the_cap_is_not_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(frame_select, "_MAX_CANVAS_PIXELS", SIZE[0] * SIZE[1] - 1)
    assert read_animation(animated("GIF", [BLANK, SCAM], [20, 60000])) is None


def with_stray_byte_before_second_frame(gif: bytes) -> bytes:
    """``gif`` with a 0x00 byte before its second image descriptor."""
    first = gif.index(b"\x2c")
    # The second descriptor follows the first frame's data and its own GCE.
    second = gif.index(b"\x21\xf9", first)
    return gif[:second] + b"\x00" + gif[second:]


def test_gif_with_a_byte_the_walk_does_not_know_is_left_to_pillow() -> None:
    """The sniff must never be stricter than the decoder, which skips such bytes."""
    data = with_stray_byte_before_second_frame(animated("GIF", [BLANK, SCAM], [20, 60000]))
    assert Image.open(io.BytesIO(data)).n_frames == 2
    assert is_animated(data)
    animation = read_animation(data)
    assert animation is not None
    assert [text_of(img) for _, img in animation.frames()] == [frame_text(SCAM)]


def test_only_blank_frames_choose_nothing() -> None:
    assert read_animation(animated("WEBP", [BLANK, BLANK], [20, 60000])) is None


def test_oversized_canvas_is_not_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(frame_select, "_MAX_CANVAS_PIXELS", 100)
    assert read_animation(animated("WEBP", [BLANK, SCAM], [20, 60000])) is None


def test_single_frame_file_with_an_animation_header_chooses_nothing() -> None:
    out = io.BytesIO()
    frame(SCAM).save(out, "WEBP", save_all=True, append_images=[], lossless=True)
    data = out.getvalue()
    assert read_animation(data) is None


def test_corrupt_animation_raises_for_the_caller_to_fall_back() -> None:
    data = animated("WEBP", [BLANK, SCAM], [20, 60000])
    broken = data[:40] + bytes(len(data) - 40)
    with pytest.raises(Exception):  # noqa: B017 - any Pillow error is a fallback
        read_animation(broken)


# --- decoy pattern -------------------------------------------------------------


@pytest.mark.parametrize(
    ("backgrounds", "durations", "decoy"),
    [
        ([BLANK, SCAM], [20, 60000], True),
        ([BLANK, BLANK, SCAM], [20, 20, 60000], True),
        ([BLANK, SCAM, PLAIN], [20, 2000, 60000], True),
        # Opening shown too long to be a flash: a slow fade-in.
        ([BLANK, SCAM], [500, 60000], False),
        # The frame after the flash is not held.
        ([BLANK, SCAM, PLAIN], [20, 300, 300], False),
        # No blank opening at all.
        ([SCAM, BLANK, PLAIN], [20, 20, 60000], False),
    ],
)
def test_decoy_pattern(
    backgrounds: list[tuple[int, int, int]], durations: list[int], decoy: bool
) -> None:
    animation = read_animation(animated("WEBP", backgrounds, durations, loop=0))
    assert animation is not None
    assert animation.decoy is decoy


def test_last_frame_of_a_played_once_animation_counts_as_held() -> None:
    animation = read_animation(animated("GIF", [BLANK, SCAM], [20, 300], loop=None))
    assert animation is not None
    assert animation.decoy


def test_frames_are_bgr() -> None:
    animation = read_animation(animated("PNG", [BLANK, MEDIUM], [20, 60000]))
    assert animation is not None
    [(_, img)] = list(animation.frames())
    assert tuple(int(v) for v in img[0, 0]) == tuple(reversed(MEDIUM))
    assert Image.fromarray(img[:, :, ::-1]).size == (480, 160)
