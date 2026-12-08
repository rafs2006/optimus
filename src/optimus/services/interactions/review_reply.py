"""The reply to "Review as scam" / ``/scamhash review``.

Says what the moderation pipeline will actually do with the submitted
verdicts, so a moderator is never told a message was handled when it was not.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from optimus.services.interactions.handlers import InteractionContext, InteractionDeps


async def review_reply(
    ctx: InteractionContext,
    deps: InteractionDeps,
    *,
    added: int,
    failed: int,
    author_id: int,
    channel_id: int,
) -> tuple[str, dict[str, Any]]:
    """Pick the reply key and its parameters for one review."""
    assert ctx.guild_id is not None  # guaranteed by the handler's permission gate
    # Report what the moderation pipeline will actually do with the submitted
    # verdicts, mirroring optimus.services.moderation.policy.decide for a
    # confirmed verdict (SCAM, confidence 1.0 -- always clears the auto-act
    # bar): safe mode and a report_only/none policy both mean "report only,
    # nothing deleted". The old unconditional "actioned <@user>" reply told a
    # moderator the message was handled even when the configured policy meant
    # the bot would deliberately do nothing to it.
    config = await deps.get_config(ctx.guild_id)
    policy = str(config.get("action_policy") or "report_only")
    params: dict[str, Any] = {
        "added": added,
        "failed": failed,
        "author_id": author_id,
        "action": policy,
    }
    if bool(config.get("safe_mode", False)):
        return ("command.reviewmsg_result_safe_mode", params)
    if policy in ("none", "report_only"):
        return ("command.reviewmsg_result_report_only", params)
    # Enforcement runs asynchronously, so "submitted" is all this reply can
    # honestly promise -- unless the bot's own permissions already rule the
    # action out, which is knowable now and is exactly the case that produced
    # a cheerful "actioned" reply followed by nothing happening. Saying it here
    # puts the fix in front of the moderator while they are still looking.
    blocked = await deps.enforcement_blocked(
        ctx.guild_id, channel_id, action=policy, locale=ctx.locale
    )
    review_channel = config.get("review_channel")
    if blocked is not None:
        params["problem"] = blocked
        return ("command.reviewmsg_result_blocked", params)
    if ctx.options.get("author_is_bot"):
        # Enforcement will run, against the message's author -- and that is a
        # bot or app, typically a reporting app's copy of the scam image, not
        # the scammer's post. Checked only now: under safe mode, a
        # non-acting policy or a blocked permission nothing is aimed at the
        # bot, and those replies already say what happens.
        return ("command.reviewmsg_result_bot_author", params)
    if review_channel is None:
        return ("command.reviewmsg_result_submitted_no_channel", params)
    params["review_channel"] = review_channel
    return ("command.reviewmsg_result_submitted", params)
