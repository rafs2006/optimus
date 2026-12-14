"""How ``/config view`` and ``/config set`` show a server's settings."""

from __future__ import annotations

from typing import Any

from optimus.i18n import translate

#: Display order for /config view; keeps related settings grouped together.
#: These keys must exactly match both the dict keys returned by
#: InteractionDeps.get_config() and the field names validate_config_set()
#: accepts for /config set -- i.e. "review_channel", never the DB column's
#: "review_channel_id" -- so a field name copied from /config view always
#: works verbatim in /config set and vice versa.
CONFIG_VIEW_ORDER = (
    "sensitivity",
    "action_policy",
    "mod_queue_threshold",
    "review_channel",
    "ban_purge_hours",
    "safe_mode",
    "retention_days",
    "locale",
    "optin_global_db",
    "optin_scan_bots",
)


def render_config_summary(current: dict[str, Any], locale: str = "en") -> str:
    """Render a guild's config dict (from ``get_config``) as a display block.

    Empty (no row yet / guild never configured) renders a single explanatory
    line rather than an empty list. ``review_channel`` renders as a real
    channel mention (or "not set") to match ``render_config_value``. Each
    field carries its one-line ``config_help.*`` explanation so ``/config
    view`` is self-documenting — mods should not need the manual to know what
    a knob does.
    """
    if not current:
        return "_No configuration set yet \u2014 defaults are in effect._"
    lines = []
    for config_field in CONFIG_VIEW_ORDER:
        if config_field not in current:
            continue
        value = current[config_field]
        # A channel mention only renders as the channel's name outside a code
        # span -- inside backticks Discord shows the literal "<#123...>", which
        # is exactly the raw id a mod would otherwise have to decode. Every
        # other value stays in backticks: it is the literal text /config set
        # accepts.
        if config_field == "review_channel":
            lines.append(
                f"**{config_field}**: " + (f"<#{value}>" if value is not None else "`not set`")
            )
            lines.append(f"-# {translate(f'config_help.{config_field}', locale)}")
            continue
        rendered = str(value)
        lines.append(f"**{config_field}**: `{rendered}`")
        lines.append(f"-# {translate(f'config_help.{config_field}', locale)}")
    return "\n".join(lines)


def render_config_value(field: str, value: Any) -> str:
    """Render a validated config value for the ``config_set_ok`` confirmation.

    ``review_channel`` stores a raw channel id (or ``None`` when cleared); show
    it as a real channel mention (or "none") instead of a bare integer/"None".
    Every other field renders as-is.

    The returned string carries its own formatting -- a mention must stay
    *outside* backticks to render as the channel's name, so the catalog template
    interpolates it bare and each field decides how it is quoted.
    """
    if field == "review_channel":
        return f"<#{value}>" if value is not None else "`none`"
    return f"`{value}`"
