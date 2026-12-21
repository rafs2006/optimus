"""Real companies one edit from a brand are not lures behind a subdomain.

Review of #97: the registrable near-miss in ``_inner_label_match`` reached
the routine subdomains of established third-party domains, so a Groq console
link read as grok.com and a data.ai help page as meta.ai. Those owners are
documented, so their domains are brand-owned, together with every host under
them; a near miss of the brand itself stays flagged behind a subdomain.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike

THIRD_PARTY = [
    "groq.com",
    "api.groq.com",
    "console.groq.com",
    "data.ai",
    "app.data.ai",
    "help.data.ai",
    "replicated.com",
    "docs.replicated.com",
    "coherent.com",
    "docs.coherent.com",
    "openal.org",
    "login.openal.org",
    "help.openal.org",
    "support.openal.org",
]


@pytest.mark.parametrize("host", THIRD_PARTY)
def test_established_third_party_domains_are_clean(host: str) -> None:
    assert is_lookalike(host) is None


@pytest.mark.parametrize(
    ("host", "brand"),
    [
        ("login.perplexiti.ai", "perplexity.ai"),
        ("docs.replicate-gift.com", "replicate.com"),
        ("login.cohere-claim.com", "cohere.com"),
        ("api.gr0k.com", "grok.com"),
        ("help.rneta.ai", "meta.ai"),
        ("0penal.org", "openai.com"),
        ("login.0pena1.org", "openai.com"),
    ],
)
def test_near_misses_of_the_brands_stay_flagged(host: str, brand: str) -> None:
    assert is_lookalike(host) == brand


@pytest.mark.parametrize("host", ["api.gr0q.com", "help.metta.ai"])
def test_short_brands_take_no_near_miss(host: str) -> None:
    # grok and meta are one or two edits from ordinary names (roku.com,
    # go.com, pro.com read as grok.com by distance); only their exact or
    # folded spelling is a lure.
    assert is_lookalike(host) is None


@pytest.mark.parametrize(
    ("host", "brand"),
    [
        ("c1aude.gr0q.com", "claude.ai"),
        ("login.c1aude.gr0q.com", "claude.ai"),
        ("c1aude-gift.gr0q.com", "claude.ai"),
        ("perp1exity.gr0q.com", "perplexity.ai"),
    ],
)
def test_a_brand_in_front_of_a_fake_owner_zone_is_still_read(host: str, brand: str) -> None:
    # gr0q.com folds to groq.com, but whoever holds gr0q.com is not Groq.
    assert is_lookalike(host) == brand
