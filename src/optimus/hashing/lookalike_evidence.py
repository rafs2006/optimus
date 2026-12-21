"""How much a lookalike domain counts toward a scan's risk.

A lookalike is ``strong`` when the brand is written out: the brand token or a
homoglyph skeleton in the label a registrant picks (``perplexity-claim.com``,
``p\u0435rplexity.ai``). It is ``weak`` when it rests on a guess: a near miss,
an OCR reading, a label behind a subdomain. A weak one with an action lure
word in the same host (``login.perplexiti-claim.ai``) is ``corroborated``.

A strong or corroborated lookalike counts as a link beside scam text and may
floor a scan at "high" on its own. A weak one adds its score but floors only
beside a second, independent signal: strong scam text, or a QR payload.
"""

from __future__ import annotations

from urllib.parse import urlparse

from optimus.hashing.lookalike import has_host_lure, match_lookalike
from optimus.hashing.url_path import as_http_url

STRONG = "strong"
CORROBORATED = "corroborated"
WEAK = "weak"

#: Text signals that, beside a weak lookalike, are the second signal a floor
#: needs. The same set that earns the full link bonus in the text scorer.
STRONG_TEXT: frozenset[str] = frozenset(
    {"claim", "credentials", "wallet", "scam_phrase", "crypto_address"}
)


def lookalike_entry(url: str, domain: str, *, source: str = "text") -> dict[str, str] | None:
    """The lookalike record for ``url`` (host ``domain``), or None.

    ``source`` is ``"qr"`` for a URL decoded from a QR code.
    """
    try:
        path = urlparse(as_http_url(url)).path
    except ValueError:
        path = ""
    hit = match_lookalike(domain, path=path)
    if hit is None:
        return None
    if hit.strong:
        evidence = STRONG
    elif has_host_lure(domain):
        evidence = CORROBORATED
    else:
        evidence = WEAK
    entry = {
        "domain": domain,
        "impersonating": hit.impersonating,
        "url": url,
        "rule": hit.rule,
        "evidence": evidence,
    }
    if source == "qr":
        entry["source"] = "qr"
    return entry


def counts_as_link(entry: dict[str, str]) -> bool:
    """Whether a lookalike is firm enough to earn the link bonus."""
    return entry.get("evidence", STRONG) != WEAK


def floors_at_high(lookalikes: list[dict[str, str]], signals: list[str]) -> bool:
    """Whether the lookalikes found are enough to floor a scan at "high".

    A strong or corroborated one is. A weak one needs a second signal: strong
    scam text in the image, or the lookalike arriving in a QR payload.
    """
    strong_text = bool(STRONG_TEXT.intersection(signals))
    return any(
        counts_as_link(entry) or entry.get("source") == "qr" or strong_text for entry in lookalikes
    )


def rule_signals(lookalikes: list[dict[str, str]]) -> list[str]:
    """The lookalike rules that fired, once each, in the order found."""
    return list(dict.fromkeys(entry["rule"] for entry in lookalikes if "rule" in entry))
