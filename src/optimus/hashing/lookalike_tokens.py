"""Reading a brand out of one host label: tokens, lure words, near misses.

The label-level vocabulary of ``lookalike``: which words a lure glues to a
brand, when a label carries a brand, and how far a near miss may be.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

# Hyphens and underscores split a label into tokens. Digits split it too,
# but only for a reading that also needs a lure word: ``9to5google`` is a
# news site, ``claude2-free`` a lure.
SEPARATOR_RE = re.compile(r"[-_]+")
TOKEN_SPLIT_RE = re.compile(r"[-_0-9]+")
# Words a lure glues to a brand with no separator (``perplexityclaim``,
# ``freechatgpt``). A fixed list: a substring match flags ``togetherness``,
# and a word missing here only leaves a host as it was before.
LURE_WORDS = frozenset(
    {
        "access", "account", "ai", "airdrop", "api", "app", "auth", "beta",
        "bonus", "chat", "claim", "claims", "credit", "credits", "drop", "event",
        "free", "gift", "gifts", "giveaway", "gpt", "help", "hq", "login", "my",
        "nitro", "official", "online", "pay", "plus", "premium", "pro", "promo",
        "reward", "rewards", "secure", "signin", "sso", "support", "token",
        "tokens", "verify", "wallet", "web",
    }
)  # fmt: skip
# The lure words that ask for an action, as opposed to naming a product part
# (``api``, ``app``, ``web``, ``pro``): one of these in a host is a second
# signal of its own (``perplexity.claim-gift.com``).
HOST_LURES = frozenset(
    {
        "access", "account", "airdrop", "auth", "bonus", "claim", "claims",
        "credit", "credits", "drop", "free", "gift", "gifts", "giveaway",
        "login", "nitro", "official", "pay", "premium", "promo", "reward",
        "rewards", "secure", "signin", "sso", "token", "tokens", "verify",
        "wallet",
    }
)  # fmt: skip
# Brands this short are within one or two edits of ordinary words and names
# (grok: go, gog, roku, groq; llama: iana, miami, figma): never a near miss,
# and a token only beside a lure word (``grok-premium``).
SHORT_BRAND = 5
# What an organisation appends to its brand for a handle (``stability-ai``,
# ``perplexityai``, ``mistralai``) on a hosting zone: still just its name.
_ORG_SUFFIXES = ("", "ai", "hq", "labs", "inc", "org")


def carries(label: str, brand: str) -> bool:
    """Whether ``label`` names ``brand`` exactly: whole, as a token, or glued.

    A brand of a letter or two (``x``) is never read out of a label. A short
    brand counts as a token or glued only beside a lure word, and a token cut
    out by digits only beside one too.
    """
    if len(brand) < 3:
        return False
    if label == brand:
        return True
    parts = TOKEN_SPLIT_RE.split(label)
    beside_lure = brand in parts and any(t in LURE_WORDS for t in parts if t != brand)
    if len(brand) > SHORT_BRAND:
        tokens = SEPARATOR_RE.split(label)
        return brand in tokens or _glued(tokens, brand, bare=True) or beside_lure
    return beside_lure or _glued(parts, brand, bare=False)


def _glued(tokens: list[str], brand: str, *, bare: bool) -> bool:
    """Whether a token is ``brand`` glued to lure words.

    Up to two lure words on each side (``freeperplexityclaim``,
    ``perplexityfreeclaim``): one word per side was bypassed by gluing on a
    second. ``bare`` allows no lure word at all.
    """
    for token in tokens:
        start = token.find(brand)
        while start != -1:
            left, right = token[:start], token[start + len(brand) :]
            if lure_words(left) and lure_words(right) and (bare or left or right):
                return True
            start = token.find(brand, start + 1)
    return False


def lure_words(text: str) -> bool:
    """Whether ``text`` is empty, or one or two lure words run together."""
    if not text or text in LURE_WORDS:
        return True
    return any(text[:i] in LURE_WORDS and text[i:] in LURE_WORDS for i in range(1, len(text)))


def host_has_lure(domain: str, brands: Iterable[str]) -> bool:
    """Whether a label of ``domain`` holds an action lure word (``HOST_LURES``).

    As a token (``perplexity.claim-gift.com``) or glued to a brand
    (``perplexityclaim``). The ending is not read: ``.gift`` is a TLD anyone
    may buy, and judged as one by the URL rules.
    """
    names = [brand for brand in brands if len(brand) >= 3]
    for label in domain.split(".")[:-1]:
        for token in TOKEN_SPLIT_RE.split(label):
            if token in HOST_LURES:
                return True
            for word in HOST_LURES:
                if token.startswith(word):
                    rest = token[len(word) :]
                elif token.endswith(word):
                    rest = token[: -len(word)]
                else:
                    continue
                if lure_words(rest) or any(rest.startswith(b) or rest.endswith(b) for b in names):
                    return True
    return False


def paired_brand(label: str, brands: list[tuple[str, str]]) -> str | None:
    """A label that is two brands as tokens (``llama-meta``): the first one's domain.

    A short brand counts as a token only beside a lure word; another brand
    beside it is as much a lure.
    """
    tokens = set(TOKEN_SPLIT_RE.split(label))
    named = [real for real, brand in brands if len(brand) >= 3 and brand in tokens]
    return named[0] if len({real.split(".")[0] for real in named}) >= 2 else None


def org_handle(label: str, brands: list[tuple[str, str]]) -> bool:
    """Whether ``label`` is just an organisation's name for itself.

    The brand, the brand plus ``ai``/``labs``/... (``stability-ai``,
    ``perplexityai``), or two brands (``meta-llama``): how the companies name
    their own pages on github.io and other hosting zones.
    """
    compact = SEPARATOR_RE.sub("", label)
    names = {brand for _real, brand in brands if len(brand) >= 3}
    if any(compact == name + suffix for name in names for suffix in _ORG_SUFFIXES):
        return True
    tokens = SEPARATOR_RE.split(label)
    return len(tokens) > 1 and all(token in names for token in tokens)


def near_miss(label: str, brand: str) -> bool:
    """Whether ``label`` is a near miss of ``brand``, scaled to its length.

    None for short brands. One edit up to nine letters, two from ten on
    (notability is two from stability). Up to eight letters, swapping "i"
    and "l" is no edit: it reads real names (openal) as brands.
    """
    if len(brand) <= SHORT_BRAND or label == brand:
        return False
    limit = 2 if len(brand) >= 10 else 1
    # Distance is at least the length gap; skip the quadratic table.
    if abs(len(label) - len(brand)) > limit or edit_distance(label, brand) > limit:
        return False
    return len(brand) > 8 or label.translate(_I_TO_L) != brand.translate(_I_TO_L)


_I_TO_L = str.maketrans("i", "l")


def edit_distance(a: str, b: str) -> int:
    """Levenshtein distance, with a swap of two neighbours as one edit."""
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    before: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            cost = min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb))
            if i and j and ca == b[j - 1] and a[i - 1] == cb:
                cost = min(cost, before[j - 1] + 1)
            curr.append(cost)
        before, prev = prev, curr
    return prev[-1]
