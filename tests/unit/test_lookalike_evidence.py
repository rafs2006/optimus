"""How a lookalike counts toward an image scan's risk.

A strong lookalike (the brand written out, or a homoglyph of it) floors a
scan at "high" alone. A weak one (near miss, OCR reading, label behind a
subdomain) adds its score but floors only beside a second signal: a lure word
in its host, strong scam text, or a QR payload. A lookalike URL is counted
once: a weak one does not also earn the untrusted-link bonus. Real lures keep
the level they had before.
"""

from __future__ import annotations

import pytest

from optimus.hashing import ocr_extract
from optimus.hashing.lookalike_evidence import (
    CORROBORATED,
    STRONG,
    WEAK,
    floors_at_high,
    lookalike_entry,
)
from optimus.services.detection import riskscan


def _scan(
    monkeypatch: pytest.MonkeyPatch, text: str, qr: list[str] | None = None
) -> tuple[str, int, list[str]] | None:
    monkeypatch.setattr(ocr_extract, "extract_text", lambda *_a, **_k: text)
    monkeypatch.setattr(riskscan, "extract_qr_urls", lambda _b: qr or [])
    findings = riskscan.scan(b"")
    return findings and (findings.risk_level, findings.risk_score, findings.signals)


@pytest.mark.parametrize(
    ("url", "evidence", "rule"),
    [
        ("perplexity-claim.com", STRONG, "lookalike_brand"),
        ("perplexity.ai.claim.com", STRONG, "lookalike_brand_domain"),
        ("perplexiti.ai", WEAK, "lookalike_near_miss"),
        ("g00gle.com", WEAK, "lookalike_ocr_fold"),
        ("login.perplexiti.ai", CORROBORATED, "lookalike_subdomain_brand"),
        ("perplexity.claim-gift.com", CORROBORATED, "lookalike_subdomain_brand"),
    ],
)
def test_entries_carry_rule_and_evidence(url: str, evidence: str, rule: str) -> None:
    entry = lookalike_entry("https://" + url, url)
    assert entry is not None
    assert (entry["evidence"], entry["rule"]) == (evidence, rule)


def test_a_qr_entry_is_marked() -> None:
    entry = lookalike_entry("perplexiti.ai", "perplexiti.ai", source="qr")
    assert entry is not None
    assert entry["source"] == "qr"


def test_weak_floors_only_with_a_second_signal() -> None:
    weak = lookalike_entry("perplexiti.ai", "perplexiti.ai")
    assert weak is not None
    assert not floors_at_high([weak], ["free_offer"])
    assert floors_at_high([weak], ["claim"])
    assert floors_at_high([{**weak, "source": "qr"}], [])


@pytest.mark.parametrize(
    ("text", "level"),
    [
        ("Claim your FREE Perplexity Pro at perplexity.claim-gift.com", "critical"),
        ("perplexity.ai.claim.com.", "critical"),
        ("visit perplexitypro-gift.com", "high"),
        ("go to \uff50\uff45\uff52\uff50\uff4c\uff45\uff58\uff49\uff54\uff59-gift.com", "high"),
        ("perp1exity.ai/gift", "high"),
        ("free gift claim at cookie.com", "high"),
    ],
)
def test_lures_keep_their_level(monkeypatch: pytest.MonkeyPatch, text: str, level: str) -> None:
    result = _scan(monkeypatch, text)
    assert result is not None
    assert result[0] == level


def test_a_weak_lookalike_alone_is_not_floored(monkeypatch: pytest.MonkeyPatch) -> None:
    result = _scan(monkeypatch, "docs moved to antrhopic.com")
    assert result is None or result[0] in ("none", "low", "medium")


def test_a_weak_lookalike_in_a_qr_code_is_floored(monkeypatch: pytest.MonkeyPatch) -> None:
    result = _scan(monkeypatch, "", qr=["https://antrhopic.com/x"])
    assert result is not None
    level, _score, signals = result
    assert level == "high"
    assert "lookalike_near_miss" in signals


def test_a_weak_lookalike_url_is_counted_once() -> None:
    weak = lookalike_entry("https://perplexiti.ai", "perplexiti.ai")
    assert weak is not None
    url = "https://perplexiti.ai"
    _signals, alone, _level = ocr_extract.find_phishing_signals(
        "free gift", urls=[url], lookalikes=[weak]
    )
    _signals, linked, _level = ocr_extract.find_phishing_signals("free gift", urls=[url])
    # free_offer 1, plus the lookalike 3; not also the untrusted-link bonus.
    assert alone == 4
    assert linked == 2


def test_rule_ids_are_signals(monkeypatch: pytest.MonkeyPatch) -> None:
    result = _scan(monkeypatch, "Claim at perplexity-claim.com")
    assert result is not None
    assert "lookalike_brand" in result[2]
