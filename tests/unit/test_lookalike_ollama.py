"""Ollama's own domains are not lookalikes of llama.com.

``ollama`` carries ``llama`` as a substring, so the first-label rule reported
``ollama.com`` and ``ollama.ai`` (and every link to a model page on them) as
impersonating ``llama.com``. Lookalikes of Ollama that pass for Llama are
still caught: written out in front of another domain or read through a
stand-in digit. ``ollama.com`` is an owner zone, so its own subdomains are
clean whatever they say.
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike


@pytest.mark.parametrize(
    "host",
    ["ollama.com", "www.ollama.com", "registry.ollama.com", "ollama.ai", "registry.ollama.ai"],
)
def test_ollama_is_not_a_lookalike(host: str) -> None:
    assert is_lookalike(host) is None


@pytest.mark.parametrize("host", ["o11ama.com", "ollama.com.verify.xyz", "llama-gift.com"])
def test_lures_around_ollama_are_still_flagged(host: str) -> None:
    assert is_lookalike(host) == "llama.com"
