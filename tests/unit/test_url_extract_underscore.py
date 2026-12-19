"""Hosts wrapped in "_" (Discord / Markdown underline and italics) are read.

"__perplexity-claim.com__" renders as an underlined link in Discord, but the
trailing "_" made the run look cut off mid-word, so its last label was dropped
and no host came out at all (main misses it too).
"""

from __future__ import annotations

import pytest

from optimus.hashing.lookalike import is_lookalike
from optimus.hashing.ocr_extract import analyze_image
from optimus.hashing.url_extract import extract_urls


@pytest.mark.parametrize(
    "text",
    [
        "__perplexity-claim.com__",
        "_perplexity-claim.com_",
        "claim at __perplexity-claim.com__ now",
        "claim at __perplexity-claim.com__.",
        "(__perplexity-claim.com__)",
        "***__perplexity-claim.com__***",
    ],
)
def test_underscore_wrapped_host_is_extracted(text: str) -> None:
    assert "perplexity-claim.com" in extract_urls(text)


def test_underscore_wrapped_host_keeps_its_path() -> None:
    assert "perplexity-claim.com/free" in extract_urls("__perplexity-claim.com/free__")


@pytest.mark.parametrize(
    ("text", "unexpected"),
    [
        # "_" followed by a letter or digit still continues a word.
        ("see openai.com_backup", "openai.com"),
        ("the field google.com_2 is set", "google.com"),
    ],
)
def test_underscore_inside_a_word_still_ends_the_run_early(text: str, unexpected: str) -> None:
    assert unexpected not in extract_urls(text)


def test_underscore_wrapped_lure_is_flagged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "optimus.hashing.ocr_extract.extract_text",
        lambda *_args, **_kwargs: "Free Pro at __perplexity-claim.com__",
    )
    analysis = analyze_image(b"")
    assert [entry["domain"] for entry in analysis["lookalikes"]] == ["perplexity-claim.com"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("__my-pro.com__", ["my-pro.com"]),
        ("_my-pro.com_", ["my-pro.com"]),
        ("__my-pro.com/x__", ["my-pro.com/x"]),
    ],
)
def test_wrapped_host_gets_no_second_reading(text: str, expected: list[str]) -> None:
    # Review of #94: a run closed by "_" is markup around a whole host, so
    # no "pro.com" (a grok.com near miss) is cut out of "__my-pro.com__".
    assert extract_urls(text) == expected


def test_run_only_opened_by_underscore_keeps_mains_reading() -> None:
    assert extract_urls("snake_my-pro.com") == ["my-pro.com", "pro.com"]


def test_wrapped_host_still_gets_its_parent_reading() -> None:
    # A closing "_" must not hide the lure main read at the first ".".
    assert extract_urls("Dr._github.com-claude-pro.ai_") == [
        "github.com-claude-pro.ai",
        "com-claude-pro.ai",
    ]


@pytest.mark.parametrize(
    ("text", "unexpected"),
    [
        ("__my-pro.com__", "pro.com"),
        ("_my-pro.com_", "pro.com"),
        ("__perplexity-gift.com__", "gift.com"),
        ("**__perplexity-claim.com/free__**", "claim.com/free"),
        ("~~__perplexity-claim.com/free__~~", "claim.com/free"),
    ],
)
def test_a_run_wrapped_in_underscores_has_no_benign_second_reading(
    text: str, unexpected: str
) -> None:
    # "_" on both sides is emphasis markup: the run is the whole host, not a
    # word main cut short after its first "-", unless that reading is a lure.
    urls = extract_urls(text)
    assert unexpected not in urls
    assert len(urls) == 1


@pytest.mark.parametrize(
    ("text", "second"),
    [
        ("_my-pro.com", "pro.com"),
        ("x_known-api.cohere.ai", "api.cohere.ai"),
    ],
)
def test_a_run_opened_but_not_closed_by_underscore_keeps_mains_reading(
    text: str, second: str
) -> None:
    assert second in extract_urls(text)


@pytest.mark.parametrize(
    "text", ["**__perplexity-claim.com/free__**", "~~__perplexity-claim.com/free__~~"]
)
def test_closing_underscore_inside_markup_is_trimmed_from_the_path(text: str) -> None:
    assert extract_urls(text) == ["perplexity-claim.com/free"]


@pytest.mark.parametrize(
    ("text", "lure", "brand"),
    [
        ("__login-perp1exity.ai__", "perp1exity.ai", "perplexity.ai"),
        ("_x-c1aude.ai_", "c1aude.ai", "claude.ai"),
        ("__free-0penai.com__", "0penai.com", "openai.com"),
        ("__my-perplexlty.ai__", "perplexlty.ai", "perplexity.ai"),
    ],
)
def test_a_lure_behind_a_prefix_word_in_a_wrapped_run_is_still_read(
    text: str, lure: str, brand: str
) -> None:
    assert lure in extract_urls(text)
    assert is_lookalike(lure) == brand
