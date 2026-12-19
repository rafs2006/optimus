"""A "|", "*" or "~" between words is a separator, read only for a phrase.

Menus, tables and arithmetic use these marks between words ("Free | Pro |
Team", "Free|Pro|Team", "5 * 3"). They score as they did before marks were
read at all, unless reading them spells a scam phrase: spoilers may hold
spaces, so "Claim || your || free || Nitro" renders as one sentence.
"""

from __future__ import annotations

import pytest

from optimus.hashing.ocr_extract import find_phishing_signals


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # Scores as on main, where no mark was read: the menu is not
        # joined into a phrase.
        ("Plans: Free | Pro | Team", (["free_offer", "impersonation"], 2, "medium")),
        ("Free | Pro | Team", (["free_offer", "impersonation"], 2, "medium")),
        ("Home | Pro | Team | Pricing", (["impersonation"], 1, "low")),
        ("Sign | In | Help", ([], 0, "none")),
        ("5 * 3 = 15", ([], 0, "none")),
        ("a ~ b", ([], 0, "none")),
        ("Free ** Pro", (["free_offer"], 1, "low")),
        # Unspaced: OCR often drops the spaces around "|".
        ("Free|Pro|Team", (["free_offer", "impersonation"], 2, "medium")),
        ("Home|Pro|Team|Pricing", (["impersonation"], 1, "low")),
    ],
)
def test_marks_between_spaces_are_prose(text: str, expected: tuple[list[str], int, str]) -> None:
    assert find_phishing_signals(text) == expected


@pytest.mark.parametrize("text", ["**Release notes** for __v2.1__", "~~old~~ new `code` > quote"])
def test_marks_touching_words_still_read_as_formatting(text: str) -> None:
    assert find_phishing_signals(text) == ([], 0, "none")


@pytest.mark.parametrize(
    "text",
    [
        "Claim || your || free || Nitro",
        "Claim * your * free * Nitro",
        "Claim ~ your ~ free ~ Nitro",
        "Claim | your | free | Nitro",
    ],
)
def test_separators_spelling_a_scam_phrase_are_read(text: str) -> None:
    assert find_phishing_signals(text) == (["free_offer", "claim", "scam_phrase"], 6, "high")
