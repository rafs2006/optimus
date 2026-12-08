"""A refused ban says why, and "Review as scam" on a bot's message warns.

Dec 7: a moderator ran "Review as scam" on a reporting app's copy of a scam
image. The verdict targeted the app, the privilege check refused the ban
(its role sits above Optimus's), and the card read a bare ``report_only``
with nothing in the log -- it looked like the configured policy was ignored.
"""

from __future__ import annotations

from types import SimpleNamespace

import fakeredis.aioredis
import pytest
from structlog.testing import capture_logs

from optimus.contracts.events import Action
from optimus.services.interactions.handlers import handle_command
from optimus.services.interactions.review_target import review_options
from optimus.services.interactions.service import render
from optimus.services.moderation.report_notes import Boundary, refused
from optimus.shared.review import ReportData
from tests.unit.test_coordinator import _build, _cfg, _event, _FakeRest, _target
from tests.unit.test_interactions_handlers import FakeDeps, _review_ctx

_CASES = [
    (_target(guild_owner_id=42), "guild_owner", "the uploader owns this server"),
    (_target(is_administrator=True), "administrator", "the uploader is an administrator"),
    (_target(top_role_position=5), "role_hierarchy", "at or above Optimus's"),
    (_target(user_id=999), "self", "the message is Optimus's own"),
]


@pytest.mark.parametrize(("target", "reason", "text"), _CASES)
async def test_refused_ban_is_explained_on_the_card_and_logged(
    target: object, reason: str, text: str
) -> None:
    reports: list[ReportData] = []
    coord = _build(
        rest=_FakeRest(),
        redis=fakeredis.aioredis.FakeRedis(decode_responses=True),
        cfg=_cfg(),
        target=target,  # type: ignore[arg-type]
        reports=reports,
        audits=[],
    )
    with capture_logs() as logs:
        result = await coord.handle_verdict(_event())

    assert result.action is Action.REPORT_ONLY
    (card,) = reports
    assert card.action_taken.startswith("report_only — delete_ban refused: ")
    assert text in card.action_taken
    (entry,) = [e for e in logs if e["event"] == "moderation_punitive_refused"]
    assert entry["reason"] == reason
    assert entry["action"] == "delete_ban"
    assert entry["uploader_id"] == 42


def test_an_unknown_refusal_still_logs_but_adds_no_note() -> None:
    with capture_logs() as logs:
        assert refused(_event(), "something_new", Action.DELETE_BAN) is None
    assert [e["reason"] for e in logs] == ["something_new"]
    assert refused(_event(), "self", Action.DELETE_BAN) is Boundary.REFUSED_SELF


@pytest.mark.asyncio
async def test_review_of_a_bot_message_warns_that_the_action_hits_the_bot() -> None:
    deps = FakeDeps(config={"action_policy": "delete_ban", "review_channel": 5})
    ctx = _review_ctx(author_id=1234)
    ctx.options["author_is_bot"] = True

    resp = await handle_command(ctx, deps)

    assert resp.i18n_key == "command.reviewmsg_result_bot_author"
    # The hash and the verdict still go in: new copies are caught.
    assert len(deps.confirmed_scams) == 1
    for locale in ("en", "sr"):
        assert "<@1234>" in render(resp, locale)
    assert "is a bot or app" in render(resp, "en")


@pytest.mark.asyncio
async def test_review_of_a_person_keeps_the_normal_reply() -> None:
    deps = FakeDeps(config={"action_policy": "delete_ban", "review_channel": 5})
    ctx = _review_ctx()
    ctx.options["author_is_bot"] = False
    resp = await handle_command(ctx, deps)
    assert resp.i18n_key == "command.reviewmsg_result_submitted"


@pytest.mark.parametrize("is_bot", [True, False])
def test_both_review_entry_points_carry_author_is_bot(is_bot: bool) -> None:
    image = SimpleNamespace(id=9, url="https://x/9.png", media_type="image/png")
    pdf = SimpleNamespace(id=10, url="https://x/a.pdf", media_type="application/pdf")
    message = SimpleNamespace(
        id=2,
        channel_id=1,
        author=SimpleNamespace(id=3, is_bot=is_bot),
        attachments=[image, pdf],
    )
    assert review_options(message) == {
        "channel_id": 1,
        "message_id": 2,
        "author_id": 3,
        "author_is_bot": is_bot,
        "attachments": [(9, "https://x/9.png")],
    }
