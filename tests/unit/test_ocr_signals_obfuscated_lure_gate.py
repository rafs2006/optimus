"""A spelled-out or leetspeak reading counts only when it names a lure.

Letter-spaced headings are UI typography ("S E T T I N G S"), and digits
inside words are version numbers and handles ("gpt4", "h3ll0"). Reading
them back helps only when the reading is a closed-list lure word or pair.
"""

from __future__ import annotations

import pytest

from optimus.hashing.markdown_marks import READING_BREAK
from optimus.hashing.obfuscated_words import deobfuscated_readings
from optimus.hashing.ocr_extract import find_phishing_signals


@pytest.mark.parametrize(
    "text",
    [
        "S E A S O N  C O L L E C T I O N",
        "P A S S W O R D S",
        "C O L L E C T I O N",
        "S E T T I N G S",
        "R E L E A S E  N O T E S",
    ],
)
def test_spaced_heading_gains_no_signal(text: str) -> None:
    assert find_phishing_signals(text) == ([], 0, "none")
    assert set(deobfuscated_readings(text).split(READING_BREAK)) == {text}


@pytest.mark.parametrize("text", ["gpt4 and h3ll0", "v2 l33t c0de", "g p t 4"])
def test_non_lure_reading_is_kept_as_written(text: str) -> None:
    assert set(deobfuscated_readings(text).split(READING_BREAK)) == {text}


@pytest.mark.parametrize("text", ["C l a i m y o u r f r e e N i t r o", "fr33 n1tr0 cl41m"])
def test_lure_reading_still_scores(text: str) -> None:
    assert find_phishing_signals(text) == (["free_offer", "claim", "scam_phrase"], 6, "high")


def test_a_run_covered_exactly_three_quarters_is_not_split() -> None:
    assert find_phishing_signals("f r e e n 1 t r o x y z") == ([], 0, "none")


def test_a_run_covered_more_than_three_quarters_is_split() -> None:
    # 9 of 11 letters are known words ("x y" is left over).
    assert find_phishing_signals("f r e e n 1 t r o x y") == (
        ["free_offer", "scam_phrase"],
        4,
        "high",
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("F r e e D i s c o r d N i t r o", (["free_offer"], 1, "low")),
        ("G e t f r e e N i t r o t o d a y", (["free_offer", "scam_phrase"], 4, "high")),
    ],
)
def test_a_filler_word_does_not_hide_a_lure(text: str, expected: object) -> None:
    assert find_phishing_signals(text) == expected


def test_each_line_is_judged_on_its_own() -> None:
    # The lure on the second line does not get "gpt4" on the first read.
    readings = deobfuscated_readings("gpt4 v2\nfr33 n1tr0 cl41m").split(READING_BREAK)
    assert all(reading.startswith("gpt4 v2\n") for reading in readings)
    assert "free nitro claim" in readings[0]


def test_a_long_run_is_not_segmented(monkeypatch: pytest.MonkeyPatch) -> None:
    from optimus.hashing import obfuscated_words

    segmented: list[str] = []
    real = obfuscated_words._segment

    def spy(word: str) -> tuple[list[str], int]:
        segmented.append(word)
        return real(word)

    monkeypatch.setattr(obfuscated_words, "_segment", spy)
    deobfuscated_readings("a|" * 40000)
    deobfuscated_readings(" ".join("freeclaimxyz" * 10))
    assert all(len(word) <= obfuscated_words._MAX_SEGMENTED for word in segmented)
    assert "free_offer" in find_phishing_signals("f r e e n 1 t r o x y")[0]
