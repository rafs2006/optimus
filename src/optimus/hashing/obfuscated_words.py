"""Readings of OCR text with spelled-out and leetspeak words put back together."""

from __future__ import annotations

import re
from collections.abc import Callable
from itertools import pairwise

from optimus.hashing.markdown_marks import READING_BREAK

# A letter, digit or symbol that may stand for a letter in a spelled-out run
# ("f r 3 3", "C l @ i m").
_PART = r"[A-Za-z0-9@$\u20ac]"
# One separator between the parts of a run: a space or tab, or one symbol
# with an optional space on each side ("C,l", "C/l", "C\u2022l", "C - l").
_SEP = r"(?: ?[^\w\s] ?|[ \t]|_)"
# Parts joined by single separators, taken whole and possessively so each
# character is visited once; runs of three or more single characters with one
# separator throughout are joined below.
_SEPARATED_RUN = re.compile(rf"{_PART}++(?:{_SEP}{_PART}++)*+")
_PART_RE = re.compile(rf"{_PART}+")
# A run of letters, digits and stand-in symbols holding at least one letter
# and at least one stand-in: "fr33", "Cl@im", "N1tro". A number alone
# ("404", "1.2.3") or a word alone is left as written.
_MIXED_WORD = re.compile(r"[A-Za-z0-9@$\u20ac!|]++")
_LETTER = re.compile(r"[A-Za-z]")
_STAND_INS = "0134578@$\u20ac!|"
# "1" and "|" stand for "i" ("Cla1m") as often as for "l" ("C1aim"), so the
# text is read once each way.
_AS_I = str.maketrans(_STAND_INS, "oieastbaseii")
_AS_L = str.maketrans(_STAND_INS, "oleastbaseil")
# Every word the signal and phrase rules match, so a run spelled out with one
# space throughout ("C l a i m y o u r f r e e") is split back into words.
# Longest first: at each position the longest word wins ("your" over "you").
_RULE_WORDS = (
    "access", "account", "act", "address", "admin", "airdrop", "api", "app", "authorize",
    "beta", "been", "bonus", "boost", "boosts", "chance", "claim", "claude", "click",
    "collect", "connect", "credit", "deadline", "early", "exclusive", "expire", "expires",
    "free", "get", "gift", "giveaway", "gpt", "have", "helper", "here", "hurry", "in",
    "key", "last",
    "limited", "login", "midjourney", "moderator", "nitro", "now", "oauth", "offer",
    "official", "openai", "password", "perplexity", "phrase", "private", "pro", "qr",
    "receive", "recovery", "redeem", "reward", "scan", "seed", "selected", "send", "sign",
    "sora", "staff", "steam", "support", "team", "the", "this", "time", "to", "verify",
    "wallet", "you", "your",
)  # fmt: skip
# Public for the check that the rules and this list do not drift apart.
RULE_WORDS: frozenset[str] = frozenset(_RULE_WORDS)
_LONGEST_RULE_WORD = max(map(len, _RULE_WORDS))
# Common words around a lure that no rule matches ("G e t f r e e N i t r o
# t o d a y"), so a spelled-out run splits through them.
_FILLER_WORDS = ("discord", "today", "now", "here", "get", "for", "and", "with")
_WORD_SET = frozenset(_RULE_WORDS + _FILLER_WORDS)
# The lengths of the known words starting with each letter, longest first.
_SIZES_BY_FIRST: dict[str, tuple[int, ...]] = {
    first: tuple(sorted({len(w) for w in _WORD_SET if w[0] == first}, reverse=True))
    for first in {w[0] for w in _WORD_SET}
}
# A spelled-out run is split even with letters no word covers ("f r e e
# n 1 t r o x y", 9 of 11), if the words cover more than this share of it,
# so one unknown word does not hide the rest. "F R E E D O M" (4 of 7) and
# "g p t 4" (3 of 4) stay whole.
_MIN_COVERED = 0.75
# Longer words and runs are not segmented into known words: a lure written
# out or glued together is a few words long ("cla1myourfr33n1tro" is 18),
# and segmenting a 40k-letter run costs 0.3 s.
_MAX_SEGMENTED = 64
# A reading is used only when it names a lure: one of these words, or one of
# these pairs. Spaced-out headings ("S E A S O N  C O L L E C T I O N", "P A
# S S W O R D S") and digits in names ("gpt4", "h3ll0") are left as written.
_LURE_WORDS = frozenset(
    {
        "airdrop", "authorize", "bonus", "boost", "boosts", "claim", "claude",
        "credit", "exclusive", "expire", "expires", "free", "giveaway", "gift",
        "gpt", "hurry", "limited", "login", "midjourney", "nitro", "oauth",
        "official", "openai", "perplexity", "recovery", "redeem", "reward",
        "selected", "sora", "steam", "support", "verify", "wallet",
    }
)  # fmt: skip
_LURE_PAIRS = frozenset(
    {("act", "now"), ("sign", "in"), ("seed", "phrase"), ("private", "key"), ("your", "password")}
)


def _segment(word: str) -> tuple[list[str], int]:
    """``word`` split into known words and leftover letters, most covered first.

    Returns the pieces and how many letters known words cover. At each
    position the longest word that keeps the best cover wins ("your" over
    "you"); a letter no word covers joins the leftover piece beside it.
    """
    word = word.lower()
    n = len(word)
    # cover[i]: letters known words cover in word[i:]; step[i]: the length of
    # the piece starting at i (0 for a leftover letter). Filled from the end.
    cover = [0] * (n + 1)
    step = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        cover[i] = cover[i + 1]
        for size in _SIZES_BY_FIRST.get(word[i], ()):
            if (
                i + size <= n
                and cover[i + size] + size > cover[i]
                and word[i : i + size] in _WORD_SET
            ):
                cover[i], step[i] = cover[i + size] + size, size
    words: list[str] = []
    i = 0
    while i < n:
        end = i + (step[i] or 1)
        if not step[i]:  # leftover letters up to the next known word
            while end < n and not step[end]:
                end += 1
        words.append(word[i:end])
        i = end
    return words, cover[0]


def _rule_words(word: str) -> list[str] | None:
    """``word`` split into known words with nothing left over, else None."""
    if len(word) > _MAX_SEGMENTED:
        return None
    words, covered = _segment(word)
    return words if covered == len(word) else None


def _names_a_lure(words: list[str], changed: list[bool] | None = None) -> bool:
    """Whether ``words`` hold a lure word or pair (with a ``changed`` word in it)."""
    flags = changed or [True] * len(words)
    if any(f and w in _LURE_WORDS for w, f in zip(words, flags, strict=True)):
        return True
    return any(
        (a, b) in _LURE_PAIRS and (fa or fb)
        for (a, fa), (b, fb) in pairwise(zip(words, flags, strict=True))
    )


def _unleet(text: str, table: dict[int, int]) -> str:
    """``text`` with its leetspeak words read, line by line.

    A line's reading is taken whole, and only if a word it changed names a
    lure, alone or beside the next word: "s3nd y0ur s33d phr4s3" reads as
    "send your seed phrase", "p3rpl3x1ty pr0 fr33" as "perplexity pro free",
    and "gpt4 and h3ll0" stays as written.
    """
    return "".join(_unleet_line(line, table) for line in text.splitlines(keepends=True))


def _unleet_line(line: str, table: dict[int, int]) -> str:
    tokens = _MIXED_WORD.findall(line)
    reads = {
        token: token.translate(table)
        for token in tokens
        if not token.isalpha() and _LETTER.search(token)
    }
    if not reads:
        return line
    words: list[str] = []
    changed: list[bool] = []
    for token in tokens:
        read = reads.get(token)
        pieces = (_rule_words(read) or [read.lower()]) if read else [token.lower()]
        words += pieces
        changed += [read is not None] * len(pieces)
    if not _names_a_lure(words, changed):
        return line
    return _MIXED_WORD.sub(lambda m: reads.get(m[0], m[0]), line)


def _split_rule_words(word: str) -> str:
    """``word`` with the rule words it is made of split apart, if any.

    Rule words count only when they cover the whole run ("login",
    "claimyourfree") or form a chain of two or more that reaches its end
    ("pleaseclaimyourfree" -> "please claim your free"). A rule word inside
    a longer word is no rule word: "collect" in "collection", "password" in
    "passwords". A chain of two or more may end in a plural ("claimyourgifts",
    "freerewards"); one plural rule word alone stays whole.
    """
    split = _split_cover(word, 1)
    if split != word:
        return split
    for tail in ("es", "s"):
        if word.lower().endswith(tail) and len(word) > len(tail):
            head = word[: -len(tail)]
            split = _split_cover(head, 2)
            if split != head:
                return split + word[-len(tail) :]
    return word


def _split_cover(word: str, fewest: int) -> str:
    """``word`` split into a cover or end chain of ``fewest``+ rule words.

    Linear: one pass from the end, a bounded look-ahead each.
    """
    lower = word.lower()
    n = len(lower)
    # count[i]: words in the cover of lower[i:] by rule words (longest word
    # first at each position), or 0 if it has none; nxt[i]: where that
    # first word ends.
    count = [0] * (n + 1)
    nxt = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        for size in range(min(_LONGEST_RULE_WORD, n - i), 0, -1):
            end = i + size
            if lower[i:end] in RULE_WORDS and (end == n or count[end]):
                count[i] = 1 + count[end] if end < n else 1
                nxt[i] = end
                break
    if count[0] >= fewest:
        start = 0
    else:
        start = next((i for i in range(1, n) if count[i] >= max(2, fewest)), n)
    if start == n:
        return word
    pieces = [word[:start]] if start else []
    i = start
    while i < n:
        pieces.append(word[i : nxt[i]])
        i = nxt[i]
    return " ".join(pieces)


def _spelled_words(joined: str) -> list[str]:
    """The words a spelled-out run reads as, or [] if it reads as none.

    Whole rule words or a closing chain first (``_split_rule_words``), else
    known words (``_segment``), two or more of them if letters no word
    covers are left over: "R E W A R D S" stays whole.
    """
    split = _split_rule_words(joined)
    if split != joined:
        return split.lower().split()
    if len(joined) > _MAX_SEGMENTED:
        return []
    words, covered = _segment(joined)
    if covered == len(joined):
        return words
    known = sum(word in _WORD_SET for word in words)
    return words if known >= 2 and covered > _MIN_COVERED * len(joined) else []


def _joiner(table: dict[int, int]) -> Callable[[re.Match[str]], str]:
    def join(match: re.Match[str]) -> str:
        run = match[0]
        spans = [(m.start(), m.end()) for m in _PART_RE.finditer(run)]
        parts = [run[a:b] for a, b in spans]
        seps = [run[b:a] for (_, b), (a, _) in pairwise(spans)]
        out: list[str] = []
        i = 0
        while i < len(parts):
            j = i
            # One separator throughout: "c.l.a.i.m y.o.u.r" is two words.
            while (
                j + 1 < len(parts)
                and len(parts[j]) == len(parts[j + 1]) == 1
                and seps[j] == seps[i]
            ):
                j += 1
            words: list[str] = []
            if j - i >= 2:  # three or more single characters
                joined = "".join(parts[i : j + 1]).translate(table)
                words = _spelled_words(joined)
            if words and _names_a_lure(words):
                out.append(" " + " ".join(words) + " ")
            else:
                out.append(
                    "".join(p + s for p, s in zip(parts[i : j + 1], seps[i:j], strict=False))
                    + parts[j]
                )
            if j < len(seps):
                out.append(seps[j])
            i = j + 1
        return "".join(out)

    return join


def deobfuscated_readings(text: str) -> str:
    """``text`` with spelled-out words joined and stand-ins mapped back.

    Two readings, one per meaning of "1" and "|", joined by the break a
    phrase rule cannot cross. Meant to be scored *in addition to* the text
    as written, so a rule that matched it still does.
    """
    return READING_BREAK.join(
        _unleet(_SEPARATED_RUN.sub(_joiner(table), text), table) for table in (_AS_I, _AS_L)
    )
