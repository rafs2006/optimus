"""Lookalike detection: is a domain impersonating an official AI domain?

Each hit names the rule that produced it and how strong its evidence is:

* strong: the brand itself, exactly, in the label a registrant picks (the
  registrable label, or a tenant's name on a hosting zone): a brand token or
  a brand glued to lure words (``perplexity-gift.com``, ``perplexitygift``),
  an official domain written out in front of
  more labels (``openai.com.verify-login.net``), or a homoglyph whose Latin
  skeleton is one of those (``\\u0441laude.ai``);
* weak: anything that needed a guess to read as the brand: a near miss
  (``perplexiti.ai``), an OCR/leet reading (``0penai.com``), the brand
  inside a longer word (``googleapis.co``) or in a subdomain label
  (``perplexity.evil.com``), the brand alone on another ending
  (``perplexity.co``), or an organisation's own handle on a hosting zone
  (``openai.github.io``).

A weak hit adds to a score but needs a second, independent signal before it
alone may raise an image to "high" (see ``lookalike_evidence``).
"""

from __future__ import annotations

from typing import NamedTuple

from optimus.hashing.brand_owned import tenant_name, zone_depth, zone_of
from optimus.hashing.lookalike_tokens import (
    SHORT_BRAND,
    TOKEN_SPLIT_RE,
    carries,
    host_has_lure,
    org_handle,
    paired_brand,
)
from optimus.hashing.lookalike_tokens import near_miss as _is_near_miss
from optimus.hashing.unicode_fold import skeleton

# Official domains of major AI companies — used for lookalike detection.
OFFICIAL_AI_DOMAINS: frozenset[str] = frozenset(
    {
        "perplexity.ai",
        "perplexity.com",
        "openai.com",
        "chatgpt.com",
        "anthropic.com",
        "claude.ai",
        "google.com",
        "deepmind.google",
        "gemini.google.com",
        "midjourney.com",
        "stability.ai",
        "huggingface.co",
        "mistral.ai",
        "x.ai",
        "grok.com",
        "cohere.com",
        "meta.ai",
        "llama.com",
        "replicate.com",
        "together.ai",
    }
)

# Rule ids, carried into the risk signals so moderator verdicts can be
# counted per rule.
HOMOGLYPH = "lookalike_homoglyph"
BRAND = "lookalike_brand"
BRAND_DOMAIN = "lookalike_brand_domain"
NEAR_MISS = "lookalike_near_miss"
OCR_FOLD = "lookalike_ocr_fold"
SUBSTRING = "lookalike_brand_substring"
SUBDOMAIN = "lookalike_subdomain_brand"
INNER_LABEL = "lookalike_inner_label"
TLD_SWAP = "lookalike_tld_swap"
TENANT_HANDLE = "lookalike_tenant_handle"
STRONG_RULES = frozenset({HOMOGLYPH, BRAND, BRAND_DOMAIN})


class Lookalike(NamedTuple):
    """An official domain a host passes for, and the rule that says so."""

    impersonating: str
    rule: str

    @property
    def strong(self) -> bool:
        return self.rule in STRONG_RULES


def is_lookalike(domain: str, official: frozenset[str] = OFFICIAL_AI_DOMAINS) -> str | None:
    """Return the official domain this domain is impersonating, or None."""
    hit = match_lookalike(domain, official=official)
    return hit.impersonating if hit else None


def match_lookalike(
    domain: str, *, path: str = "", official: frozenset[str] = OFFICIAL_AI_DOMAINS
) -> Lookalike | None:
    """The official domain ``domain`` impersonates and the rule, or None.

    ``path`` is the URL path, read only on a path-hosted tenant zone
    (``storage.googleapis.com/<bucket>/...``), where it names the tenant.
    """
    domain = domain.lower().strip()
    if not domain:
        return None

    # An official domain, an owner zone, or a host under either is safe; on
    # a tenant zone only the tenant's own name is judged. Checked on the
    # domain as written: a homoglyph of one is a lure, caught below.
    zone = zone_of(domain, official)
    if zone:
        name, tenant = zone
        if not tenant:
            return None
        leading = tenant_name(domain, name, path)
        return _judge_tenant(skeleton(leading), official) if leading else None

    # A homoglyph (Cyrillic "\u0441" in "\u0441laude.ai", or "cl\u00e0ude.ai")
    # reaches here as punycode, which no rule below recognises. Compare its
    # Latin skeleton instead: a skeleton in an official or owner zone is a
    # pure homoglyph. The skeleton may stay partly non-Latin
    # ("claude-\u0432xo\u0434.ai"); the rules below then run on it, so the
    # mapped brand still matches.
    folded = skeleton(domain)
    if folded != domain:
        zone = zone_of(folded, official)
        if zone:
            return _homoglyph_of_zone(folded, *zone, path, official)
        domain = folded

    return _judge(domain, official)


def _judge_tenant(leading: str, official: frozenset[str]) -> Lookalike | None:
    """The labels a tenant picked, as a host of their own and as a name.

    As a host (``perplexity-claim.com`` in ``perplexity-claim.com.storage.
    googleapis.com``), and again in front of a placeholder registrable domain,
    so that a single label (``perplexiti``) is a registrable label too.
    """
    hit = _judge(leading + _PLACEHOLDER, official) or (
        _judge(leading, official) if "." in leading else None
    )
    # An organisation's own page (openai.github.io, meta-llama.github.io):
    # still named after the brand, but how its own projects are named.
    first = leading.split(".")[0]
    if (
        hit
        and hit.strong
        and org_handle(first, _brands(official))
        and not has_host_lure(leading + _PLACEHOLDER, official)
    ):
        return Lookalike(hit.impersonating, TENANT_HANDLE)
    return hit


# Stands in for the zone: a reserved name (RFC 2606) no brand is near.
_PLACEHOLDER = ".invalid"


def _homoglyph_of_zone(
    folded: str, zone: str, tenant: bool, path: str, official: frozenset[str]
) -> Lookalike | None:
    """A host whose skeleton is in an official, owner or tenant zone.

    Named after the official brand it passes for: the one in the labels in
    front of the zone, else the zone's own (``\u0445.com`` passes for x.ai).
    A zone that carries no brand (``w\u0435b.app``) is no AI lookalike.
    """
    if zone in official:
        return Lookalike(zone, HOMOGLYPH)
    leading = tenant_name(folded, zone, path) if tenant else folded[: -len(zone) - 1]
    hit = _judge_tenant(leading, official) if leading else None
    if hit:
        return Lookalike(hit.impersonating, HOMOGLYPH)
    # The zone's own name, where it holds a brand (``googl\u0435apis.com``).
    labels = zone.split(".")
    named = labels[_registrable_index(labels)]
    for real, brand in _brands(official):
        if named == brand or (len(brand) >= 3 and brand in named):
            return Lookalike(real, HOMOGLYPH)
    hit = _judge(zone, official)
    return Lookalike(hit.impersonating, HOMOGLYPH) if hit else None


# Second-level labels under a two-letter country code that are a public
# suffix themselves (``co.uk``, ``com.br``): the label before them is the one
# a registrant picks. A short list, not the Public Suffix List: a miss only
# means one more label is judged, and that label is a generic word.
_SECOND_LEVEL = frozenset({"ac", "co", "com", "edu", "gov", "ltd", "ne", "net", "or", "org"})


def _brands(official: frozenset[str]) -> list[tuple[str, str]]:
    """``(official domain, brand label)``, sorted so the domain named is stable."""
    return [(real, real.split(".")[0]) for real in sorted(official)]


def has_host_lure(domain: str, official: frozenset[str] = OFFICIAL_AI_DOMAINS) -> bool:
    """Whether a label of ``domain`` holds an action lure word (``HOST_LURES``)."""
    return host_has_lure(domain, [brand for _real, brand in _brands(official)])


def _registrable_index(labels: list[str]) -> int:
    """Index of the label a registrant picks: the one before the suffix."""
    keep = len(labels) - 1
    if keep >= 2 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        keep -= 1
    return max(keep - 1, 0)


def _judge(domain: str, official: frozenset[str]) -> Lookalike | None:
    """The strongest rule ``domain`` trips: as written, else read through OCR."""
    hit = _rules(domain, official, near_miss=True)
    if hit:
        return hit
    folded = _folded_match(domain, official)
    return Lookalike(folded, OCR_FOLD) if folded else None


def _rules(domain: str, official: frozenset[str], *, near_miss: bool) -> Lookalike | None:
    labels = domain.split(".")
    reg = _registrable_index(labels)
    brands = _brands(official)
    hit = _written_brand(labels, reg, brands, official) or _guessed_brand(
        labels, reg, brands, near_miss=near_miss
    )
    if hit or reg == 0 or not has_host_lure(domain, official):
        return hit
    return _inner_label_match(labels, reg, brands, near_miss=near_miss)


def _written_brand(
    labels: list[str], reg: int, brands: list[tuple[str, str]], official: frozenset[str]
) -> Lookalike | None:
    """The strong rules: a brand written out where a registrant picked it."""
    for real, _brand in brands:
        parts = real.split(".")
        # An official domain written out with more labels after it.
        if any(labels[i : i + len(parts)] == parts for i in range(len(labels) - len(parts))):
            return Lookalike(real, BRAND_DOMAIN)
    # An owner zone written out the same way (``ollama.com.verify.xyz``).
    written = _owner_zone_written_out(labels, reg, official)
    if written:
        return Lookalike(written, BRAND_DOMAIN)
    for real, brand in brands:
        # The brand on another ending (perplexity.co, claude.io): weak, as
        # someone may hold it for a name of their own. The same at any depth:
        # a subdomain in front changes nothing (www.perplexity.co).
        if labels[reg] == brand and len(brand) >= 3:
            return Lookalike(real, TLD_SWAP)
        # The brand as a token or glued to lure words in the registrable label.
        if carries(labels[reg], brand):
            return Lookalike(real, BRAND)
    paired = paired_brand(labels[reg], brands)
    return Lookalike(paired, BRAND) if paired else None


def _guessed_brand(
    labels: list[str], reg: int, brands: list[tuple[str, str]], *, near_miss: bool
) -> Lookalike | None:
    """The weak rules: a near miss, or a brand outside the registrable label."""
    for real, brand in brands:
        if reg == 0 and near_miss and _is_near_miss(labels[0], brand):
            return Lookalike(real, NEAR_MISS)
        # Behind a subdomain, a registrable label one letter off in place
        # (``www2.antrhopic.com``). Not one that adds letters
        # (docs.replicated.com), nor the brand on another ending
        # (docs.claude.io): those need a lure word (``_inner_label_match``).
        if reg > 0 and _typo_behind_subdomain(labels[reg], brand, near_miss=near_miss):
            return Lookalike(real, SUBDOMAIN)
        # The brand inside a longer first label (``googleapis.co``). Not in a
        # registrable label behind a subdomain: docs.replicated.com.
        if len(brand) > SHORT_BRAND and brand in labels[0] and labels[0] != brand:
            return Lookalike(real, SUBDOMAIN if reg > 0 else SUBSTRING)
        if reg > 0 and carries(labels[0], brand):
            return Lookalike(real, SUBDOMAIN)
    return None


def _inner_label_match(
    labels: list[str], reg: int, brands: list[tuple[str, str]], *, near_miss: bool
) -> Lookalike | None:
    """A brand a host carries behind its first label, beside a lure word.

    ``login.perplexity-claim.com`` hides the brand from the first-label rule
    behind a throwaway subdomain. Judged only when the host also holds a
    lure word (see ``has_host_lure``): ``api.groq.com``,
    ``docs.replicated.com`` and ``docs.claude.io`` are someone's own hosts.
    Then by the registrable label as a near miss (``login.perplexiti.ai``),
    the registrable label that is the brand (``verify.claude.io``), or a
    label in between that carries the brand (``login.perplexity.claim.com``).
    """
    for real, brand in brands:
        if labels[reg] == brand or (near_miss and _is_near_miss(labels[reg], brand)):
            return Lookalike(real, INNER_LABEL)
        if any(carries(label, brand) for label in labels[1:reg]):
            return Lookalike(real, INNER_LABEL)
    return None


def _owner_zone_written_out(labels: list[str], reg: int, official: frozenset[str]) -> str | None:
    """An owner zone in front of someone else's registrable label.

    ``ollama.com.verify.xyz``. Only in front of it: in ``x.com.br`` the
    zone's labels are the registrable name itself.
    """
    depth = zone_depth(official)
    for end in range(reg, 1, -1):
        zone = zone_of(".".join(labels[max(0, end - depth) : end]), official)
        if zone and not zone[1]:
            return _zone_brand(labels[:end], official)
    return None


def _typo_behind_subdomain(label: str, brand: str, *, near_miss: bool) -> bool:
    """A near miss that keeps the brand's length: a letter swapped or replaced."""
    return near_miss and len(label) == len(brand) and _is_near_miss(label, brand)


def _zone_brand(zone_labels: list[str], official: frozenset[str]) -> str:
    """The official domain an owner zone passes for, else the zone itself.

    The first brand its labels name or hold: ``llama.meta.com`` passes for
    llama.com, ``ollama.com`` for llama.com, ``google-analytics.com`` for
    google.com.
    """
    for label in zone_labels:
        for real, brand in _brands(official):
            if label == brand or (len(brand) >= 3 and brand in label):
                return real
    return ".".join(zone_labels)


# Stand-ins OCR and leetspeak use for the letters of a brand: "0pena1",
# "c1aude", "g00gle", "rnidjourney", "anthroplc". Each reading folds them on
# both sides of a comparison. "1" is read once as "i" and once as "l". A third
# reading merges "i" and "l", which OCR confuses with no digit; it reads
# real names as brands (iana, openal, ilama), so it folds only a label that
# itself holds a stand-in digit or a lure word (``ciaude-help``, not the
# ``openal-soft`` in ``openal-soft.login-portal.org``).
_STAND_INS = "0|34579"
_READINGS = (
    str.maketrans("1" + _STAND_INS, "i" + "oleastg"),
    str.maketrans("1" + _STAND_INS, "l" + "oleastg"),
)
_MERGE_IL = str.maketrans("1i" + _STAND_INS, "ll" + "oleastg")
_FOLD_PAIRS = (("rn", "m"), ("vv", "w"))


def _ocr_fold(text: str, reading: dict[int, int]) -> str:
    text = text.translate(reading)
    for pair, letter in _FOLD_PAIRS:
        text = text.replace(pair, letter)
    return text


def _folded_match(domain: str, official: frozenset[str]) -> str | None:
    """The exact rules again, with stand-ins folded in host and brands alike.

    Exact matches only: a near miss of a guessed reading is two guesses.
    """
    readings: list[tuple[dict[int, int], str, list[str] | None]] = [
        (r, _ocr_fold(domain, r), None) for r in _READINGS
    ]
    readings += [
        (_MERGE_IL, merged, carriers) for merged, carriers in _merge_il_labels(domain, official)
    ]
    for reading, folded, carriers in readings:
        if folded == domain:
            continue
        # Folded into an owner zone (``o11ama.com``). A zone named after no
        # brand (``gr0q.com`` is groq.com) is judged by the rules below: the
        # labels in front of it may still carry one (``c1aude.gr0q.com``).
        zone = zone_of(folded, official)
        if zone and not zone[1]:
            brand = _zone_brand(folded.split("."), official)
            if brand in official:
                return brand
        by_fold = {_ocr_fold(real, reading): real for real in sorted(official, reverse=True)}
        if carriers is not None:
            # Only the brands a merged label carries: the merge is no
            # reading of the labels beside it.
            by_fold = {k: v for k, v in by_fold.items() if _carried(k, carriers)}
        # Also with hyphens dropped (``0pen-ai.com``): still an exact match.
        for candidate in dict.fromkeys((folded, folded.replace("-", ""))):
            hit = _rules(candidate, frozenset(by_fold), near_miss=False)
            if hit:
                return by_fold[hit.impersonating]
    return None


def _merge_il_labels(domain: str, official: frozenset[str]) -> list[tuple[str, list[str]]]:
    """i/l-merged readings of ``domain``, each with the labels merged in it.

    First each label that vouches for the merge (a stand-in digit or a lure
    word of its own), then also the registrable label of a host one of them
    vouches for (``login.ciaude.com``); a subdomain beside a vouching label
    is never merged (``openal-soft.login-portal.org``).
    """
    labels = domain.split(".")
    vouched = [index for index, label in enumerate(labels[:-1]) if _vouches(label, official)]
    if not vouched:
        return []
    merged = list(labels)
    for index in vouched:
        merged[index] = _ocr_fold(labels[index], _MERGE_IL)
    out = [(".".join(merged), [merged[index] for index in vouched])]
    reg = _registrable_index(labels)
    if reg not in vouched:
        merged[reg] = _ocr_fold(labels[reg], _MERGE_IL)
        out.append((".".join(merged), [merged[reg]]))
    return out


# Lure words that vouch for the i/l reading of their own label only: the
# action lures, and the help-desk words a fake support page uses.
_MERGE_VOUCH = frozenset({"help", "support"})


def _vouches(label: str, official: frozenset[str]) -> bool:
    if any(c in label for c in "1" + _STAND_INS):
        return True
    return not _MERGE_VOUCH.isdisjoint(TOKEN_SPLIT_RE.split(label)) or has_host_lure(
        label + _PLACEHOLDER, official
    )


def _carried(folded_brand: str, labels: list[str]) -> bool:
    """Whether a label carries the folded brand's name: as a token if short."""
    name = folded_brand.split(".")[0]
    return any(
        name in label if len(name) > SHORT_BRAND else name in TOKEN_SPLIT_RE.split(label)
        for label in labels
    )
