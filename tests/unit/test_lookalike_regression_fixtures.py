"""Regression fixtures for the lookalike rules: real domains and real lures.

``tests/fixtures/lookalike`` holds four lists. Real domains from the Tranco
top 20k that an earlier rule set flagged (``clean_top_domains.txt``) must stay
clean; real domains that still read as a brand (``weak_top_domains.txt``) may
be a weak hit, never a strong one, and the few still read as strong are
pinned (``strong_top_domains.txt``); lure hosts (``lure_domains.txt``) must
stay caught at the strength listed, and lift a mild offer ("Free trial at
...") from medium to high. A rule change that trades one list for another
fails here.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from optimus.hashing import ocr_extract
from optimus.hashing.lookalike import match_lookalike
from optimus.hashing.ocr_extract import normalize_domain
from optimus.services.detection import riskscan

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "lookalike"


def _lines(name: str) -> list[str]:
    text = (_FIXTURES / name).read_text(encoding="utf-8")
    return [line for line in text.splitlines() if line and not line.startswith("#")]


CLEAN = _lines("clean_top_domains.txt")
WEAK = _lines("weak_top_domains.txt")
STRONG_TOP = [tuple(line.split("\t")) for line in _lines("strong_top_domains.txt")]
# Host, the brand it impersonates, and the strength its hit must have.
LURES = [tuple(line.split("\t")) for line in _lines("lure_domains.txt")]
TARGETS = [(host, target) for host, target, _strength in LURES]
STRONG_LURES = [host for host, _target, strength in LURES if strength == "strong"]


def _level(monkeypatch: pytest.MonkeyPatch, text: str) -> str | None:
    monkeypatch.setattr(ocr_extract, "extract_text", lambda *_a, **_k: text)
    monkeypatch.setattr(riskscan, "extract_qr_urls", lambda _b: [])
    findings = riskscan.scan(b"")
    return findings.risk_level if findings else None


def test_fixture_lists_are_not_empty() -> None:
    assert len(CLEAN) > 200
    assert WEAK
    assert len(LURES) > 20
    assert {strength for _host, _target, strength in LURES} == {"strong", "weak"}


@pytest.mark.parametrize("domain", CLEAN)
def test_real_top_domains_stay_clean(domain: str) -> None:
    assert match_lookalike(normalize_domain("https://" + domain)) is None


@pytest.mark.parametrize("domain", WEAK)
def test_real_top_domains_are_never_strong(domain: str) -> None:
    hit = match_lookalike(normalize_domain("https://" + domain))
    assert hit is None or not hit.strong


@pytest.mark.parametrize(("host", "target", "strength"), LURES)
def test_lures_stay_caught(host: str, target: str, strength: str) -> None:
    hit = match_lookalike(normalize_domain("https://" + host))
    assert hit is not None
    assert hit.impersonating == target
    assert hit.strong is (strength == "strong")


@pytest.mark.parametrize(("domain", "target"), STRONG_TOP)
def test_top_domains_still_read_as_strong_are_pinned(domain: str, target: str) -> None:
    hit = match_lookalike(normalize_domain("https://" + domain))
    assert hit is not None
    assert (hit.impersonating, hit.strong) == (target, True)


@pytest.mark.parametrize(("host", "_target"), TARGETS)
def test_a_lure_beside_a_mild_offer_scans_high(
    monkeypatch: pytest.MonkeyPatch, host: str, _target: str
) -> None:
    # "Free trial" alone is medium: the lure host is what lifts it to high.
    assert _level(monkeypatch, "Free trial at example.com") == "medium"
    assert _level(monkeypatch, f"Free trial at {host}") in {"high", "critical"}


@pytest.mark.parametrize("host", STRONG_LURES)
def test_a_strong_lure_alone_scans_high(monkeypatch: pytest.MonkeyPatch, host: str) -> None:
    assert _level(monkeypatch, f"Visit {host}") in {"high", "critical"}


@pytest.mark.parametrize("domain", CLEAN)
def test_a_real_domain_beside_a_mild_offer_is_not_high(
    monkeypatch: pytest.MonkeyPatch, domain: str
) -> None:
    assert _level(monkeypatch, f"Free trial at {domain}") not in {"high", "critical"}


@pytest.mark.parametrize("domain", WEAK)
def test_a_weak_real_domain_alone_is_not_high(monkeypatch: pytest.MonkeyPatch, domain: str) -> None:
    assert _level(monkeypatch, f"Read more at {domain}") not in {"high", "critical"}
