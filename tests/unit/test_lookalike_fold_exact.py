"""OCR and leetspeak readings of a host match a brand exactly, never nearly.

A near miss of a guessed reading is two guesses, and the "i"/"l" merge reads
ordinary names as brands: iana.com, miami.com and ilama.org came out as
llama.com, openal-soft.info as openai.com. Each such host floored an image
scan at "high". Real stand-in lures are still caught.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import OCR_FOLD, is_lookalike, match_lookalike


@pytest.mark.parametrize(
    "host",
    [
        "iana.com",
        "miami.com",
        "cookie.com",
        "corner.com",
        "openal-soft.info",
        "openal.github.io",
        "ilama.org",
        "openal.com",
        "figma.com",
        "klarna.com",
        "9mod.com",
    ],
)
def test_real_names_are_not_read_as_brands(host: str) -> None:
    assert is_lookalike(host) is None


@pytest.mark.parametrize(
    ("host", "target"),
    [
        ("0pena1.com", "openai.com"),
        ("c1aude.ai", "claude.ai"),
        ("g00gle.com", "google.com"),
        ("rnidjourney.com", "midjourney.com"),
        ("o11ama.com", "llama.com"),
        # The "i"/"l" merge still runs beside a stand-in digit or a lure word.
        ("openal-claim.com", "openai.com"),
        ("0penal.com", "openai.com"),
        # A hyphen dropped from the reading is still an exact match.
        ("0pen-ai.com", "openai.com"),
        ("c1au-de.ai", "claude.ai"),
    ],
)
def test_stand_in_lures_are_still_caught(host: str, target: str) -> None:
    assert is_lookalike(host) == target


def test_a_fold_is_a_weak_rule() -> None:
    hit = match_lookalike("g00gle.com")
    assert hit is not None
    assert hit.rule == OCR_FOLD
    assert not hit.strong


def test_digits_split_a_brand_token_only_beside_a_lure_word() -> None:
    # 9to5google is a news site; claude2-free is a lure.
    hit = match_lookalike("9to5google.com")
    assert hit is not None
    assert not hit.strong
    strong = match_lookalike("claude2-free.com")
    assert strong is not None
    assert strong.strong
