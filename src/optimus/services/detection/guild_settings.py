"""Per-server settings the detection worker reads at match time."""

from __future__ import annotations

from optimus.core.config import Sensitivity, Settings
from optimus.db.engine import SessionScope
from optimus.db.models import Guild
from optimus.db.repositories import GuildRepository, WhitelistRepository
from optimus.services.detection.matcher import WhitelistEntry
from optimus.shared.thresholds import queue_threshold


class GuildSettings:
    """Reads one server's row for each hook :class:`DetectionWorker` takes."""

    def __init__(self, scope: SessionScope, settings: Settings) -> None:
        self._scope = scope
        self._settings = settings

    async def _guild(self, guild_id: int) -> Guild | None:
        async with self._scope() as session:
            return await GuildRepository(session).get(guild_id)

    async def whitelist(self, guild_id: int) -> list[WhitelistEntry]:
        async with self._scope() as session:
            rows = await WhitelistRepository(session, guild_id).list()
            return [WhitelistEntry(phash=r.phash) for r in rows]

    async def sensitivity(self, guild_id: int) -> Sensitivity:
        guild = await self._guild(guild_id)
        if guild is None:
            return self._settings.sensitivity_default
        return Sensitivity(guild.sensitivity)

    async def global_optin(self, guild_id: int) -> bool:
        # Default False: an unconfigured guild is never matched against the
        # shared global set — consuming it is strictly opt-in.
        guild = await self._guild(guild_id)
        return bool(guild is not None and guild.optin_global_db)

    async def queue_threshold(self, guild_id: int) -> float:
        """The server's queue bar: a match below it still gets the risk scan."""
        return queue_threshold(await self._guild(guild_id), self._settings)
