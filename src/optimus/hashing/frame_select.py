"""Pick the frames of an animated image that a viewer actually sees.

``cv2.imdecode`` returns the first frame of a GIF, an animated WebP or an
APNG, and nothing else. A viewer sees the animation: an opening frame shown for
20 ms and then a frame held for a minute look like the second frame, while a
scan of the first one finds nothing. This module reads the animation instead,
for the OCR/QR risk scan.

Static images never get here: :func:`is_animated` reads only the container
header (the WebP ``VP8X`` animation flag, the PNG chunks before ``IDAT``, the
GIF block structure) and imports nothing, and every other image stays on the
single-frame path.

Reading an animation takes two passes over Pillow's frame sequence, so at most
one full-resolution frame is rendered at a time:

1. Survey, bounded in frames and time: each frame's display time and whether it
   is near-blank, judged on a small grayscale thumbnail.
2. Render only the chosen frames (:meth:`Animation.frames`), strongest claim
   first.

The chosen frames are the ones shown longest, at most :data:`MAX_FRAMES`, with
near-blank frames skipped (no text can be read in them) and frame 0 left out:
the caller scans that one as a still image first. The last frame of an
animation that does not loop forever stays on screen once it ends, so it counts
as shown longest. Anything unexpected raises, and the caller keeps the still
scan's result.
"""

from __future__ import annotations

import io
import math
import time
from collections.abc import Callable, Generator
from dataclasses import dataclass
from typing import TYPE_CHECKING

import numpy as np

if TYPE_CHECKING:
    from PIL import Image

#: Frames rendered and scanned per image, at most.
MAX_FRAMES = 3
#: The wall time the survey may take, which is what bounds its cost: a
#: 10,000-frame GIF is cut off here (about 3,500 frames in) instead of stalling
#: the scan. The frame count is only a backstop for the survey's list on a fast
#: host: 70,000 1x1 frames fit the deadline and add 4 MiB. The render pass may
#: spend the same time again, decoding only.
_SURVEY_SECONDS = 3.0
_MAX_SURVEY_FRAMES = 100_000
_RENDER_SECONDS = 3.0
#: Canvas size above which the animation is not read frame by frame: what the
#: hash decoder admits, since Pillow refuses an image only above twice its
#: 24 MP ``max_image_pixels``. A full 47.6 MP scan peaked under 800 MB, well
#: inside the scan child's 2 GiB address-space limit.
_MAX_CANVAS_PIXELS = 48_000_000
#: Rendered frames larger than this are scaled down to it. OCR reads at most
#: 1600 px on a side anyway, and QR cost grows with the pixel count.
_WORK_PIXELS = 24_000_000
#: Chunks walked to cut a truncated WebP back to whole chunks; past this the
#: file is opened as it is (and fails, so the still path runs).
_WEBP_WALK_CHUNKS = 100_000
#: A frame is near-blank when its luminance spans at most this many levels on
#: a thumbnail at most this many pixels on a side.
_THUMB_SIDE = 256
_BLANK_RANGE = 24
#: Browsers show a frame whose delay is 10 ms or less for 100 ms.
_MIN_DELAY_MS = 10.0
_CLAMPED_DELAY_MS = 100.0
#: The decoy pattern: near-blank opening frames shown for at most this long in
#: total, followed by a frame held at least this long.
_DECOY_OPENING_MS = 100.0
_DECOY_HELD_MS = 2000.0
#: Bounds on the header walks. Past them the file is treated as possibly
#: animated, so that padding cannot push it onto the single-frame path; the
#: frame survey then finds out.
_GIF_WALK_STEPS = 1_000_000
_PNG_WALK_CHUNKS = 4096

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def is_animated(data: bytes) -> bool:
    """Whether ``data`` is a GIF, WebP or PNG with more than one frame.

    Reads the container header only. A false positive costs a frame survey
    that finds one frame; a false negative is today's single-frame scan.
    """
    try:
        if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
            # Extended format: VP8X first, flags byte bit 1 is animation.
            return data[12:16] == b"VP8X" and bool(data[20] & 0x02)
        if data[:6] in (b"GIF87a", b"GIF89a"):
            return _gif_has_two_images(data)
        if data[:8] == _PNG_SIGNATURE:
            return _png_has_actl(data)
    except IndexError:
        return False
    return False


def _gif_has_two_images(data: bytes) -> bool:
    """Walk the GIF blocks until a second image descriptor or the end."""
    flags = data[10]
    pos = 13 + (3 * (2 << (flags & 7)) if flags & 0x80 else 0)
    images = steps = 0
    while pos < len(data):
        block = data[pos]
        if block == 0x2C:
            images += 1
            if images > 1:
                return True
            local = data[pos + 9]
            pos += 11 + (3 * (2 << (local & 7)) if local & 0x80 else 0)
        elif block == 0x21:
            pos += 2
        else:
            # At the trailer there is one image. Pillow skips any other byte
            # it does not know and reads on, so padding must not push a GIF
            # onto the single-frame path: let the survey decide, at the cost
            # of one Pillow open.
            return block != 0x3B
        while pos < len(data):
            size = data[pos]
            pos += size + 1
            steps += 1
            if size == 0:
                break
            if steps > _GIF_WALK_STEPS:
                return True
    return False


def _png_has_actl(data: bytes) -> bool:
    """Whether an ``acTL`` chunk comes before the first ``IDAT``."""
    pos = len(_PNG_SIGNATURE)
    for _ in range(_PNG_WALK_CHUNKS):
        if pos + 8 > len(data):
            return False
        kind = data[pos + 4 : pos + 8]
        if kind == b"acTL":
            return True
        if kind in (b"IDAT", b"IEND"):
            return False
        pos += 12 + int.from_bytes(data[pos : pos + 4], "big")
    return True


@dataclass(frozen=True, slots=True)
class _Seen:
    """One surveyed frame."""

    index: int
    shown_ms: float
    blank: bool


class Animation:
    """An animated image and the frames chosen from it."""

    def __init__(
        self,
        data: bytes,
        chosen: tuple[int, ...],
        *,
        decoy: bool,
        clock: Callable[[], float],
    ) -> None:
        self._data = data
        #: Frame indices to scan, strongest claim first (shown longest).
        self.chosen = chosen
        #: Near-blank opening frames flashed before a long-held frame.
        self.decoy = decoy
        #: Error type of the unreadable frame that ended the survey, if any.
        self.cut_short: str | None = None
        self._clock = clock

    def frames(self) -> Generator[tuple[int, np.ndarray], None, None]:
        """Render the chosen frames as BGR arrays, strongest claim first.

        Priority order, so a cut-off render loses the weakest frame. Seeking
        back restarts decoding from the first frame, which the survey has
        already shown fits its deadline. Stops once the render time is spent;
        only decoding counts, because the caller's OCR between frames has its
        own budget, and counting it here would let frames scanned first push
        the rest out.

        A fresh decoder, not the survey's: a GIF frame placed past the logical
        screen grows Pillow's canvas for every frame after it, back to the
        first one included, and the survey may have seeked past such a frame.
        """
        from PIL import Image

        image = Image.open(io.BytesIO(self._data))
        screen = image.size
        spent = 0.0
        for index in self.chosen:
            if spent > _RENDER_SECONDS:
                return
            started = self._clock()
            image.seek(index)
            shown = _to_work_size(_on_screen(image, screen).convert("RGB"))
            bgr = np.ascontiguousarray(np.asarray(shown)[:, :, ::-1])
            del shown
            spent += self._clock() - started
            yield index, bgr
            del bgr


def read_animation(data: bytes, *, clock: Callable[[], float] = time.monotonic) -> Animation | None:
    """Survey the animation in ``data`` and choose its frames.

    Frame 0 is never chosen: it is what the still scan reads, and the caller
    scans it that way first. ``None`` when there is nothing to choose: fewer
    than two frames (one is enough when it is an APNG's only animation frame,
    which the still decoder never shows), a canvas over the size cap, or no
    frame after frame 0 that is not near-blank.
    Raises when Pillow cannot read the file or its first frame; a later frame
    that cannot be read ends the survey there, as it ends the animation in a
    browser.
    """
    from PIL import Image

    whole = _whole_webp_chunks(data)
    image = Image.open(io.BytesIO(whole))
    width, height = image.size
    if width * height > _MAX_CANVAS_PIXELS:
        return None
    # Read before the survey: GIF keeps it from the header.
    loops_forever = image.info.get("loop", 1) == 0
    # An APNG's default image can be left out of the animation; Pillow then
    # shows it as frame 0, which a viewer never sees, but the still path reads.
    first = 1 if image.info.get("default_image") else 0
    seen, complete, cut_short = _survey(image, first, (width, height), clock)
    if len(seen) < 2 - first:
        return None
    if complete and not loops_forever:
        # Played once (or a few times), it ends on its last frame.
        last = seen[-1]
        seen[-1] = _Seen(last.index, math.inf, last.blank)
    # Frame 0 is the image the still scan reads, and the caller has already
    # scanned it that way; the slots go to the frames it never sees. An APNG
    # whose default image is not part of the animation keeps its first
    # animation frame eligible: the still scan read the default image instead.
    chosen = _choose([frame for frame in seen if frame.index != 0], MAX_FRAMES)
    if not chosen:
        return None
    animation = Animation(whole, chosen, decoy=_has_decoy(seen), clock=clock)
    animation.cut_short = cut_short or ("truncated_webp" if whole is not data else None)
    return animation


def _whole_webp_chunks(data: bytes) -> bytes:
    """A truncated WebP cut back to its last whole chunk, with its size fixed.

    libwebp will not open a WebP whose last frame is cut off, while a browser
    shows the frames before it. Anything else, including a whole WebP, is
    returned as it is.
    """
    if data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return data
    if int.from_bytes(data[4:8], "little") + 8 <= len(data):
        return data
    pos = 12
    for _ in range(_WEBP_WALK_CHUNKS):
        if pos + 8 > len(data):
            break
        size = int.from_bytes(data[pos + 4 : pos + 8], "little")
        end = pos + 8 + size + (size & 1)
        if end > len(data):
            break
        pos = end
    else:
        return data
    return b"RIFF" + (pos - 8).to_bytes(4, "little") + data[8:pos]


def _survey(
    image: Image.Image, index: int, screen: tuple[int, int], clock: Callable[[], float]
) -> tuple[list[_Seen], bool, str | None]:
    """Display time and blankness from frame ``index`` on.

    Also whether the end was reached, and the error type that cut the survey
    short at an unreadable frame after the first, if one did. A cut-short
    animation counts as not ended, so its last readable frame is not taken to
    stay on screen.
    """
    deadline = clock() + _SURVEY_SECONDS
    seen: list[_Seen] = []
    while len(seen) < _MAX_SURVEY_FRAMES and clock() <= deadline:
        try:
            image.seek(index)
            # Blankness first: it loads the frame, and WebP sets the frame's
            # duration only once it is loaded.
            blank = _is_blank(_on_screen(image, screen))
        except EOFError:
            return seen, True, None
        except Exception as exc:
            if not seen:
                raise
            return seen, False, type(exc).__name__
        seen.append(_Seen(index, _shown_ms(image.info.get("duration")), blank))
        index += 1
    return seen, False, None


class CanvasGrewError(ValueError):
    """A frame grew the decoder's canvas past the size cap."""


def _on_screen(image: Image.Image, screen: tuple[int, int]) -> Image.Image:
    """The current frame clipped to the logical screen, as a browser shows it.

    Pillow grows its GIF canvas to fit a frame placed past the logical screen
    and keeps it grown, so every later frame is padded out to that size. Raises
    before decoding a frame whose canvas would exceed the size cap.
    """
    if image.size == screen:
        return image
    width, height = image.size
    if width * height > _MAX_CANVAS_PIXELS:
        raise CanvasGrewError(f"canvas grew to {width}x{height}")
    return image.crop((0, 0, *screen))


def _to_work_size(rgb: Image.Image) -> Image.Image:
    """``rgb`` scaled down to at most :data:`_WORK_PIXELS`, aspect kept."""
    width, height = rgb.size
    if width * height <= _WORK_PIXELS:
        return rgb
    scale = math.sqrt(_WORK_PIXELS / (width * height))
    size = (max(1, int(width * scale)), max(1, int(height * scale)))
    from PIL import Image

    return rgb.resize(size, Image.Resampling.BOX)


def _shown_ms(duration: object) -> float:
    """How long a browser shows a frame with this delay, in milliseconds."""
    delay = float(duration) if isinstance(duration, int | float) else 0.0
    return _CLAMPED_DELAY_MS if delay <= _MIN_DELAY_MS else delay


def _is_blank(image: Image.Image) -> bool:
    """Whether the current frame is near-uniform: no text can be read in it."""
    gray = image.convert("L")
    gray.thumbnail((_THUMB_SIDE, _THUMB_SIDE))
    levels = np.asarray(gray)
    return int(levels.max()) - int(levels.min()) <= _BLANK_RANGE


def _choose(seen: list[_Seen], limit: int) -> tuple[int, ...]:
    """The non-blank frames shown longest, at most ``limit``.

    Frames shown equally long are spread evenly across the animation, first
    one included, so a looping animation of equal frames is sampled from start
    to end rather than at its first few frames.
    """
    visible = [frame for frame in seen if not frame.blank]
    chosen: list[int] = []
    for shown in sorted({frame.shown_ms for frame in visible}, reverse=True):
        room = limit - len(chosen)
        if room <= 0:
            break
        tied = [frame.index for frame in visible if frame.shown_ms == shown]
        if len(tied) > room:
            step = (len(tied) - 1) / max(1, room - 1)
            tied = [tied[round(i * step)] for i in range(room)]
        chosen.extend(tied)
    return tuple(chosen)


def _has_decoy(seen: list[_Seen]) -> bool:
    """Near-blank frames flashed briefly first, then a frame held long."""
    opening = 0.0
    for position, frame in enumerate(seen):
        if not frame.blank:
            return position > 0 and frame.shown_ms >= _DECOY_HELD_MS
        opening += frame.shown_ms
        if opening > _DECOY_OPENING_MS:
            return False
    return False
