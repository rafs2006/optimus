"""A brand behind a subdomain is judged only beside a lure word in the host.

Subdomains of someone else's domain are routine: api.groq.com, app.data.ai,
docs.replicated.com and docs.coherent.com came out as lookalikes of
grok.com, meta.ai, replicate.com and cohere.com. A lure word in the host
(login, claim, verify) still brings the rule back. The brand itself as the
registrable label on another ending (docs.claude.io, www.perplexity.co) is a
weak hit at any depth: a subdomain in front does not clear a TLD swap.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import (
    TLD_SWAP,
    Lookalike,
    has_host_lure,
    is_lookalike,
    match_lookalike,
)


@pytest.mark.parametrize(
    "host",
    [
        "api.groq.com",
        "console.groq.com",
        "app.data.ai",
        "help.data.ai",
        "docs.replicated.com",
        "docs.coherent.com",
    ],
)
def test_subdomains_of_other_domains_are_clean(host: str) -> None:
    assert is_lookalike(host) is None


@pytest.mark.parametrize(
    ("host", "target"),
    [
        ("docs.claude.io", "claude.ai"),
        ("www.perplexity.co", "perplexity.ai"),
        ("www.openai.co", "openai.com"),
        ("my.claude.pro", "claude.ai"),
        ("perplexity.co", "perplexity.ai"),
        ("cdn.midjourney.app", "midjourney.com"),
    ],
)
def test_a_tld_swap_is_weak_at_any_depth(host: str, target: str) -> None:
    hit = match_lookalike(host)
    assert hit == Lookalike(target, TLD_SWAP)
    assert not hit.strong


@pytest.mark.parametrize(
    ("host", "target"),
    [
        ("login.claude.io", "claude.ai"),
        ("verify.perplexity.co", "perplexity.ai"),
        ("claim.replicatte.com", "replicate.com"),
        # A same-length typo of the registrable label needs no lure word.
        ("www2.antrhopic.com", "anthropic.com"),
    ],
)
def test_a_lure_word_brings_the_rule_back(host: str, target: str) -> None:
    assert is_lookalike(host) == target


@pytest.mark.parametrize(
    ("host", "lure"),
    [
        ("perplexity.claim-gift.com", True),
        ("perplexityclaim.com", True),
        ("login.example.com", True),
        ("docs.example.com", False),
        # The TLD is not read: .gift is a TLD anyone may buy.
        ("example.gift", False),
    ],
)
def test_host_lure(host: str, lure: bool) -> None:
    assert has_host_lure(host) is lure
