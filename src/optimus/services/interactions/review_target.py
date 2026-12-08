"""What a review needs to know about its target message.

Both entry points -- the "Review as scam" context menu and ``/scamhash review``
with a message link -- resolve the target message into the same options.
"""

from __future__ import annotations

from typing import Any


def image_attachments(attachments: Any) -> list[tuple[int, str]]:
    """Filter a message's attachments down to ``(id, url)`` pairs for images.

    A scam post usually carries several images (screenshots, QR codes) but can
    also attach unrelated files (e.g. a PDF) that ``attachment_hash`` cannot
    decode -- filtering on ``media_type`` here avoids a doomed fetch attempt
    for those rather than surfacing them as a per-attachment failure later.
    """
    return [
        (int(att.id), att.url) for att in attachments if (att.media_type or "").startswith("image/")
    ]


def review_options(message: Any) -> dict[str, Any]:
    """The target message's facts a review needs; ``author_is_bot`` gets a warning."""
    return {
        "channel_id": int(message.channel_id),
        "message_id": int(message.id),
        "author_id": int(message.author.id),
        "author_is_bot": bool(getattr(message.author, "is_bot", False)),
        "attachments": image_attachments(message.attachments),
    }
