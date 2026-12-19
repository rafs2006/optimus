"""Meta's own Llama site is not a lookalike of llama.com.

``llama.meta.com`` sits under the brand-owned ``meta.com``, and the rule for
the labels in front of an owned domain read its ``llama`` label as a lure.
Meta holds both, so the host and its subdomains are clean. meta.com is an
owner zone: no one else names a host under it, so no label there is a lure
(``openai.meta.com`` is Meta's to name). The zone written out in front of
another domain, or glued to another brand, is still caught.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike


@pytest.mark.parametrize(
    "host",
    [
        "llama.meta.com",
        "www.llama.meta.com",
        "about.meta.com",
        "llama.developer.meta.com",
        "openal.meta.com",
        "llama-gift.meta.com",
        "openai.meta.com",
    ],
)
def test_meta_llama_site_is_clean(host: str) -> None:
    assert is_lookalike(host) is None


@pytest.mark.parametrize(
    ("host", "brand"),
    [
        ("llama.meta.com.verify.xyz", "llama.com"),
        ("llama-meta.com", "llama.com"),
    ],
)
def test_lures_around_it_are_still_flagged(host: str, brand: str) -> None:
    assert is_lookalike(host) == brand
