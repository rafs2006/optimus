"""Which guilds the retention sweep covers, and the window for each.

Not guild-scoped on purpose: the sweep has to reach every guild that still
holds detections, appeals or mod actions, including one that never got a
``guilds`` row or whose row was deleted. Those fall back to the default window.
"""

from __future__ import annotations

from sqlalchemy import select, union
from sqlalchemy.ext.asyncio import AsyncSession

from optimus.db.models import Appeal, Detection, Guild, ModAction


class RetentionRepository:
    """Account-wide lookup of per-guild retention windows for the sweep job."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def windows(self, *, default_days: int) -> dict[int, int]:
        """Map every guild with retained rows or a config row to its window in days.

        Configured guilds keep their ``retention_days``; guild ids that appear
        only in the purged tables get ``default_days``.
        """
        configured = await self._session.execute(select(Guild.guild_id, Guild.retention_days))
        result = {gid: days or default_days for gid, days in configured.all()}
        stored = union(
            select(Detection.guild_id), select(Appeal.guild_id), select(ModAction.guild_id)
        )
        for gid in (await self._session.execute(stored)).scalars():
            result.setdefault(gid, default_days)
        return result
