"""Per-server confidence bars more than one service reads."""

from __future__ import annotations

from optimus.core.config import Settings
from optimus.db.models import Guild


def queue_threshold(guild: Guild | None, settings: Settings) -> float:
    """A server's ``mod_queue_threshold``, clamped to the auto-act bar.

    ``/config set`` refuses a value above the auto-act bar, but a row written
    before that check -- or one left above it when the deployment lowers
    ``OPTIMUS_MOD_AUTO_ACT_THRESHOLD`` -- would otherwise make the policy
    engine raise on every image in that server. The detection worker reads
    the same bar to decide which matches still get the OCR/QR risk scan.
    """
    bar = guild.mod_queue_threshold if guild is not None else settings.mod_queue_threshold
    return min(bar, settings.mod_auto_act_threshold)
