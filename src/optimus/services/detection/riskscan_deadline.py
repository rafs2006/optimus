"""When a risk scan must be done: on the wall clock and on its own CPU time.

The sandboxed child is killed by its parent when the wall timeout runs out,
and by the kernel (``SIGXCPU``) when its own CPU time reaches ``RLIMIT_CPU``.
The two clocks run apart: a multithreaded OpenCV call spends CPU faster than
wall time, a Tesseract run in its own process spends wall time and none of
the child's CPU. Work that is optional, the later frames of an animation,
checks both before it starts and starts nothing that either cannot fit.

Imports nothing heavy: the child builds a :class:`Deadline` before OpenCV is
loaded.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Deadline:
    """The last moment on each clock; ``math.inf`` for a clock without one."""

    #: On ``wall_clock`` (``time.monotonic``).
    wall: float = math.inf
    #: On ``cpu_clock`` (``time.process_time``: this process's user and system
    #: time since it started, which is what ``RLIMIT_CPU`` counts).
    cpu: float = math.inf
    wall_clock: Callable[[], float] = time.monotonic
    cpu_clock: Callable[[], float] = time.process_time

    def left(self) -> float:
        """Seconds left on whichever clock runs out first."""
        return min(self.wall - self.wall_clock(), self.cpu - self.cpu_clock())
