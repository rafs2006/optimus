"""Owner zones and tenant zones.

An owner zone (googlevideo.com, meta.com) names every host under it itself,
so none of them is a lure. A tenant zone (storage.googleapis.com, netlify.app)
hands out names to anyone: the zone host itself is clean, the name a tenant
picked (a leading label, or the bucket in the path) is judged like any domain.
The longest matching zone wins, so firebasestorage.googleapis.com is a tenant
zone inside the googleapis.com owner zone.
"""

from __future__ import annotations

import time

import pytest

from optimus.hashing.brand_owned import OWNER_ZONES, TENANT_ZONES, tenant_name, zone_depth, zone_of
from optimus.hashing.lookalike import TENANT_HANDLE, Lookalike, is_lookalike, match_lookalike


@pytest.mark.parametrize(
    "host",
    [
        "rr6---sn-1iamalqe.googlevideo.com",
        "llama.developer.meta.com",
        "openal.meta.com",
        "groups.google.org",
        "googlemail.com",
        "chromium.googlesource.com",
        "maps.google.co.uk",
        "blog.google",
        "storage.googleapis.com",
        "my-site.netlify.app",
        "octocat.github.io",
        # Verified owner zones: Claude artifacts, OpenAI's speech demo,
        # Replicate output files, redirects to the brand's own site.
        "claude.site",
        "abc123.claude.site",
        "www.openai.fm",
        "pbxt.replicate.delivery",
        "huggingface.com",
        "google.dev",
        "stabilityai.com",
        "mistralai.com",
    ],
)
def test_owner_zone_hosts_and_bare_tenant_zones_are_clean(host: str) -> None:
    assert is_lookalike(host) is None


@pytest.mark.parametrize(
    ("host", "path", "target"),
    [
        ("perplexiti.storage.googleapis.com", "", "perplexity.ai"),
        ("storage.googleapis.com", "/perplexity-gift/x.html", "perplexity.ai"),
        ("firebasestorage.googleapis.com", "/v0/b/claude-pro.appspot.com/o/x", "claude.ai"),
        ("sites.google.com", "/view/openai-gift", "openai.com"),
        ("grok-premium.netlify.app", "", "grok.com"),
        ("perplexity-claim.pages.dev", "", "perplexity.ai"),
        ("chatgpt-free.web.app", "", "chatgpt.com"),
    ],
)
def test_tenant_names_are_judged(host: str, path: str, target: str) -> None:
    hit = match_lookalike(host, path=path)
    assert hit is not None
    assert hit.impersonating == target


def test_the_longest_zone_wins() -> None:
    assert zone_of("x.firebasestorage.googleapis.com") == ("firebasestorage.googleapis.com", True)
    assert zone_of("x.googleapis.com") == ("googleapis.com", False)
    assert zone_of("a.b.storage.googleapis.com") == ("storage.googleapis.com", True)


def test_tenant_name_reads_the_bucket_only_on_the_bare_zone() -> None:
    assert tenant_name("storage.googleapis.com", "storage.googleapis.com", "/b/o") == "b"
    assert tenant_name("a.storage.googleapis.com", "storage.googleapis.com", "/b/o") == "a"
    assert tenant_name("netlify.app", "netlify.app", "/perplexity") == ""


def test_tiers_do_not_overlap() -> None:
    assert not OWNER_ZONES & TENANT_ZONES


@pytest.mark.parametrize(
    ("host", "target"),
    [
        ("google.github.io", "google.com"),
        ("openai.github.io", "openai.com"),
        ("huggingface.github.io", "huggingface.co"),
        ("meta-llama.github.io", "llama.com"),
        ("mistralai.github.io", "mistral.ai"),
        ("stability-ai.github.io", "stability.ai"),
        ("perplexityai.github.io", "perplexity.ai"),
    ],
)
def test_an_organisation_handle_on_a_tenant_zone_is_weak(host: str, target: str) -> None:
    # How the companies name their own pages: still a brand, but no lure.
    hit = match_lookalike(host)
    assert hit is not None
    assert hit.impersonating == target
    assert not hit.strong


@pytest.mark.parametrize(
    ("host", "target"),
    [
        ("claude-max.vercel.app", "claude.ai"),
        ("openai-gift.github.io", "openai.com"),
        ("perplexityai-claim.github.io", "perplexity.ai"),
    ],
)
def test_a_handle_with_a_lure_stays_strong(host: str, target: str) -> None:
    hit = match_lookalike(host)
    assert hit is not None
    assert hit.impersonating == target
    assert hit.strong
    assert hit != Lookalike(target, TENANT_HANDLE)


def test_zone_depth_covers_every_listed_zone() -> None:
    zones = OWNER_ZONES | TENANT_ZONES
    assert zone_depth() == max(zone.count(".") + 1 for zone in zones)
    assert zone_depth(frozenset({"a.b.c.d.e.f.g.h"})) == max(zone_depth(), 8)


@pytest.mark.parametrize(
    ("host", "zone"),
    [
        ("x." * 2000 + "perplexiti.storage.googleapis.com", ("storage.googleapis.com", True)),
        ("x." * 2000 + "api.groq.com", ("groq.com", False)),
        ("x." * 2000 + "example.com", None),
    ],
)
def test_a_deep_host_finds_the_same_zone(host: str, zone: tuple[str, bool] | None) -> None:
    assert zone_of(host) == zone


def test_a_host_of_a_thousand_labels_is_judged_in_linear_time() -> None:
    # Each prefix used to try every suffix: 4.7 s for this host, built the way
    # the 64 KiB host bench builds it.
    host = "a" * 60 + "." + ".".join("b" * 60 for _ in range(1060)) + ".com"
    started = time.perf_counter()
    assert is_lookalike(host) is None
    assert time.perf_counter() - started < 1.0
