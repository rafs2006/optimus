"""Discord / Markdown marks read out of OCR text before scam wording is scored."""

from __future__ import annotations

import re
from collections.abc import Sequence

# Discord / Markdown formatting, removed before scoring: "_" is a word
# character, so \b failed on "__Claim__", and marks split "claim your free".
# "`" is always a mark. Runs of "*", and doubled "||" or "~~", are marks
# when they touch a letter or digit ("**Claim**", "fr||ee||"). Underscores
# are marks only as a pair around text ("_Claim_", "__free__", "cl__aim__");
# a lone one is part of a name ("self._oauth", "api__key", "_expire()") and
# is kept.
#
# Any other "*", "~" or "|" is a separator: between spaces ("Free | Pro |
# Team", "5 * 3", "Claim || your || free") or a single "|" or "~", which
# Discord does not format ("Free|Pro|Team"). Separators are kept unless the
# caller reads them too (``separators=True``); read_marks does so only when
# that reading yields a scam phrase.
#
# Between two letters a mark is read both ways: deleted, as Discord renders
# "cl**aim**" and "fr||ee||" as one word, and as a space, as a reader splits
# "**Claim**your**free**Pro". Elsewhere it is a space.
_EMPHASIS_MARKS = re.compile(r"[*~|`]+")
# Each run of "_" is taken whole, once, from its start (a bare "(_+)" retried
# every suffix of a long run: quadratic), and the text between the pair stops
# at the next "_" or line, so the pass stays linear.
_UNDERSCORE_PAIR = re.compile(r"(?<!_)(_++)([^_\s](?:[^_\n]*?[^_\s])?)\1(?!\w)")
_LETTER_OR_DIGIT = re.compile(r"[^\W_]")
# Stands in for an underscore pair read as a space while "*", "~" and "|"
# are judged; a letter-or-digit neighbour for them, a space in the result.
_FORMER_MARK = "\x01"
# Joins the two readings; \s+ in a phrase rule cannot cross it.
READING_BREAK = "\n\x00\n"


def _touches_word(text: str, start: int, end: int) -> bool:
    before = text[start - 1] if start > 0 else " "
    after = text[end] if end < len(text) else " "
    return any(c == _FORMER_MARK or c.isalnum() for c in (before, after))


def _inside_word(text: str, start: int, end: int) -> bool:
    return (
        start > 0
        and end < len(text)
        and bool(_LETTER_OR_DIGIT.match(text, start - 1))
        and bool(_LETTER_OR_DIGIT.match(text, end))
    )


def _is_separator(run: str, text: str, start: int, end: int) -> bool:
    if "`" in run:
        return False
    return run in ("|", "~") or not _touches_word(text, start, end)


def strip_markdown_marks(text: str, *, separators: bool = False) -> str:
    """Both readings of ``text`` without its Markdown marks (see above).

    With ``separators``, the "*", "~" and "|" separators are read as marks
    too.
    """
    text = text.replace(_FORMER_MARK, " ")

    def reading(join: bool) -> str:
        def mark(source: str, start: int, end: int) -> str:
            if not _inside_word(source, start, end):
                return " "
            if join:
                return ""
            return source[start:end] if source[start] == "_" else " "

        def pair(match: re.Match[str]) -> str:
            # A pair read as a space still touches the "*" or "~" around it
            # ("***__Claim__***"): kept as _FORMER_MARK until that is judged.
            opener = mark(text, match.start(1), match.end(1)).replace(" ", _FORMER_MARK)
            closer = mark(text, match.end(2), match.end()).replace(" ", _FORMER_MARK)
            return opener + match[2] + closer

        def emphasis(match: re.Match[str]) -> str:
            start, end = match.start(), match.end()
            if not separators and _is_separator(match[0], unpaired, start, end):
                return match[0]
            return mark(unpaired, start, end)

        unpaired = _UNDERSCORE_PAIR.sub(pair, text)
        return _EMPHASIS_MARKS.sub(emphasis, unpaired).replace(_FORMER_MARK, " ")

    return reading(join=True) + READING_BREAK + reading(join=False)


def read_marks(text: str, phrases: Sequence[re.Pattern[str]]) -> str:
    """``text`` without its Markdown marks; separators read only for a phrase.

    "Claim || your || free || Nitro" reads as the scam phrase it spells, one
    of ``phrases``; "Free | Pro | Team" and "Free|Pro|Team" stay a menu.
    """
    marks = strip_markdown_marks(text)
    if not _SEPARATOR_CHARS.search(text):
        return marks
    spread = strip_markdown_marks(text, separators=True)
    if spread == marks:
        return marks
    found = [p for p in phrases if p.search(spread)]
    if found and any(not p.search(marks) for p in found):
        return spread
    return marks


_SEPARATOR_CHARS = re.compile("[*~|]")
