"""Turn what was read out of one image (or one frame) into risk-scan findings.

Split from :mod:`optimus.services.detection.riskscan` so the still-image scan
and the animated-frame scan (:mod:`optimus.services.detection.riskscan_frames`)
score a reading the same way.
"""

from __future__ import annotations

from typing import Any

from optimus.contracts.events import OcrFindings
from optimus.hashing.lookalike_evidence import floors_at_high, lookalike_entry
from optimus.hashing.ocr_extract import (
    _repair_urls,
    extract_urls,
    find_phishing_signals,
    normalize_domain,
)

#: Cap the URLs carried onto the review card -- embed field values are small
#: and one hostile image could OCR into dozens of strings.
_MAX_CARD_URLS = 5


def assess(analysis: dict[str, Any], qr_payloads: list[str]) -> OcrFindings | None:
    """Score an OCR ``analysis`` together with the image's QR payloads.

    ``analysis`` is what :func:`optimus.hashing.ocr_extract.analyze_text`
    returns. ``None`` when there is nothing noteworthy.
    """
    urls: list[str] = list(analysis["urls"])
    lookalikes: list[dict[str, str]] = list(analysis["lookalikes"])
    _add_qr_payloads(qr_payloads, urls, lookalikes)

    # Re-score with the QR-augmented URL/lookalike sets so "scam text + QR
    # link" earns the same co-occurrence bonus as "scam text + typed link".
    signals, score, risk_level = find_phishing_signals(
        analysis["text"], urls=urls, lookalikes=lookalikes
    )

    # A lookalike domain is a strong signal even with no readable scam text
    # (e.g. a QR-only image pointing at perplexity-claim.com): floor it at
    # "high" so it reaches the mod queue instead of dying at "none". A guessed
    # one (near miss, OCR reading) floors only beside a second signal: strong
    # scam text, a lure word in its host, or a QR payload.
    if floors_at_high(lookalikes, signals) and risk_level in ("none", "low", "medium"):
        risk_level = "high"
        score = max(score, 4)
        if "lookalike_domain" not in signals:
            signals = [*signals, "lookalike_domain"]

    if risk_level == "none" and not qr_payloads:
        return None

    return OcrFindings(
        risk_level=risk_level,
        risk_score=score,
        signals=signals,
        lookalike_domains=[
            f"{entry['domain']} \u2192 {entry['impersonating']}" for entry in lookalikes
        ][:_MAX_CARD_URLS],
        qr_urls=qr_payloads[:_MAX_CARD_URLS],
    )


def _add_qr_payloads(
    qr_payloads: list[str], urls: list[str], lookalikes: list[dict[str, str]]
) -> None:
    """Add the URLs and lookalikes in ``qr_payloads`` to ``urls``, ``lookalikes``."""
    for payload in qr_payloads:
        # QR payloads are arbitrary text; run them through the same repair +
        # extraction pipeline as OCR'd text so a defanged QR URL still parses.
        # QR codes also often encode a bare domain with no scheme, which the
        # URL regex won't match -- fall back to the whole payload then.
        repaired = _repair_urls(payload)
        candidates = extract_urls(repaired) or [repaired.strip()]
        for candidate in candidates:
            if not candidate:
                continue
            if candidate not in urls:
                urls.append(candidate)
            domain = normalize_domain(candidate)
            if not domain or any(entry["domain"] == domain for entry in lookalikes):
                continue
            entry = lookalike_entry(candidate, domain, source="qr")
            if entry:
                lookalikes.append(entry)
