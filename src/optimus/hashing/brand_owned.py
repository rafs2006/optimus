"""Hosts that carry an AI brand but are not lures, in two tiers.

``lookalike`` reads the brand in a host's labels as impersonation, which is
right for ``openai-gift.xyz`` and wrong for the brand's own infrastructure
(``googlevideo.com``, ``google.de``) and for established domains whose name
happens to equal a brand (``x.com``, ``gemini.com``).

* An owner zone is a registrable domain only its owner can put names under.
  The zone and every host below it are trusted: ``rr6---sn-1iamalqe.
  googlevideo.com`` and ``llama.developer.meta.com`` are not lures.
* A tenant zone is a host where anyone can create a name: a bucket in
  ``<bucket>.storage.googleapis.com``, a site in ``<site>.web.app``. Only the
  zone itself is trusted. The name a tenant picked (the labels in front of
  the zone, or the bucket in the path of a path-hosted zone) is judged by the
  normal rules, as if it were a registrable domain of its own.

The zone a host belongs to is its longest matching suffix, so a tenant zone
under an owner zone (``storage.googleapis.com`` under ``googleapis.com``)
wins. Lookalikes *of* these zones are still caught: ``lookalike`` checks them
on the host as written, before folding homoglyphs.

Keep the owner tier to domains whose owner is documented; a wrong entry there
hides every lure under it.
"""

from __future__ import annotations

import re

# Google's country search domains, from https://www.google.com/supported_domains
# (fetched 2026-12-18), without the leading "google.".
_GOOGLE_COUNTRY_SUFFIXES: tuple[str, ...] = (
    "ad",
    "ae",
    "al",
    "am",
    "as",
    "at",
    "az",
    "ba",
    "be",
    "bf",
    "bg",
    "bi",
    "bj",
    "bs",
    "bt",
    "by",
    "ca",
    "cat",
    "cd",
    "cf",
    "cg",
    "ch",
    "ci",
    "cl",
    "cm",
    "cn",
    "co.ao",
    "co.bw",
    "co.ck",
    "co.cr",
    "co.id",
    "co.il",
    "co.in",
    "co.jp",
    "co.ke",
    "co.kr",
    "co.ls",
    "co.ma",
    "co.mz",
    "co.nz",
    "co.th",
    "co.tz",
    "co.ug",
    "co.uk",
    "co.uz",
    "co.ve",
    "co.vi",
    "co.za",
    "co.zm",
    "co.zw",
    "com.af",
    "com.ag",
    "com.ar",
    "com.au",
    "com.bd",
    "com.bh",
    "com.bn",
    "com.bo",
    "com.br",
    "com.bz",
    "com.co",
    "com.cu",
    "com.cy",
    "com.do",
    "com.ec",
    "com.eg",
    "com.et",
    "com.fj",
    "com.gh",
    "com.gi",
    "com.gt",
    "com.hk",
    "com.jm",
    "com.kh",
    "com.kw",
    "com.lb",
    "com.ly",
    "com.mm",
    "com.mt",
    "com.mx",
    "com.my",
    "com.na",
    "com.ng",
    "com.ni",
    "com.np",
    "com.om",
    "com.pa",
    "com.pe",
    "com.pg",
    "com.ph",
    "com.pk",
    "com.pr",
    "com.py",
    "com.qa",
    "com.sa",
    "com.sb",
    "com.sg",
    "com.sl",
    "com.sv",
    "com.tj",
    "com.tr",
    "com.tw",
    "com.ua",
    "com.uy",
    "com.vc",
    "com.vn",
    "cv",
    "cz",
    "de",
    "dj",
    "dk",
    "dm",
    "dz",
    "ee",
    "es",
    "fi",
    "fm",
    "fr",
    "ga",
    "ge",
    "gg",
    "gl",
    "gm",
    "gr",
    "gy",
    "hn",
    "hr",
    "ht",
    "hu",
    "ie",
    "im",
    "iq",
    "is",
    "it",
    "je",
    "jo",
    "kg",
    "ki",
    "kz",
    "la",
    "li",
    "lk",
    "lt",
    "lu",
    "lv",
    "md",
    "me",
    "mg",
    "mk",
    "ml",
    "mn",
    "mu",
    "mv",
    "mw",
    "ne",
    "nl",
    "no",
    "nr",
    "nu",
    "pl",
    "pn",
    "ps",
    "pt",
    "ro",
    "rs",
    "ru",
    "rw",
    "sc",
    "se",
    "sh",
    "si",
    "sk",
    "sm",
    "sn",
    "so",
    "sr",
    "st",
    "td",
    "tg",
    "tl",
    "tm",
    "tn",
    "to",
    "tt",
    "vu",
    "ws",
)

# Google-held names beyond the search domains above. Each is delegated to
# Google's own name servers and served by them: ns1.google.com answers for the
# zone authoritatively, with dns-admin.google.com as the SOA contact, and
# refuses names it does not host (checked 2026-12-19). google.us and
# google.com.ai also list Google LLC as registrant, googleapis.cn Google's
# Shanghai entity.
_GOOGLE_HELD: tuple[str, ...] = (
    "google.com.ai",
    "google.com.nf",
    "google.eu",
    "google.gp",
    "google.in",
    "google.ms",
    "google.net",
    "google.org",
    "google.tk",
    "google.us",
    "google.vg",
    "googl.com",
    "googleapis.cn",
    "googleblog.com",
    "googlemail.com",
    "googleoptimize.com",
    "googlesource.com",
    "googletagservices.com",
    "googlezip.net",
    "thinkwithgoogle.com",
    "withgoogle.com",
)

OWNER_ZONES: frozenset[str] = frozenset(
    {
        # Google infrastructure: APIs, analytics, ads, video.
        "googleapis.com",
        "google-analytics.com",
        "googletagmanager.com",
        "googlesyndication.com",
        "googleadservices.com",
        "googlevideo.com",
        "deepmind.com",
        # The .google top-level domain: its registry is Google's (IANA root
        # zone database, Charleston Road Registry), so nobody else holds a
        # name in it (gemini.google, blog.google).
        "google",
        # Anthropic's second Claude domain (claude.com, status.claude.com).
        "claude.com",
        # Cohere's API host (api.cohere.ai) and Together's (api.together.xyz).
        "cohere.ai",
        "together.xyz",
        # Established companies one edit from a brand: Groq (AI inference),
        # data.ai (formerly App Annie), Replicated, Coherent Corp., OpenAL
        # (the open audio library, openal.org).
        "groq.com",
        "data.ai",
        "replicated.com",
        "coherent.com",
        "openal.org",
        # Established domains whose name equals a brand's first label.
        "x.com",
        "meta.com",
        "gemini.com",
        # Ollama (ollama.com, ollama.ai): "ollama" carries "llama".
        "ollama.com",
        "ollama.ai",
        # Published Claude artifacts (claude.site), OpenAI's speech demo
        # (openai.fm), Replicate's output files (replicate.delivery).
        "claude.site",
        "openai.fm",
        "replicate.delivery",
        # Redirects to a brand's own site: huggingface.co, developers.google.com,
        # stability.ai, mistral.ai.
        "huggingface.com",
        "google.dev",
        "stabilityai.com",
        "mistralai.com",
        *_GOOGLE_HELD,
        *("google." + suffix for suffix in _GOOGLE_COUNTRY_SUFFIXES),
    }
)

TENANT_ZONES: frozenset[str] = frozenset(
    {
        # Google Cloud Storage and Firebase buckets, Google user content.
        "storage.googleapis.com",
        "firebasestorage.googleapis.com",
        "googleusercontent.com",
        "sites.google.com",
        # Google-held (served by ns1.google.com, as above), but the labels in
        # front are a user's or project's name: Page Creator, Code hosting.
        "googlecode.com",
        "googlehosted.com",
        "googlepages.com",
        # Static and app hosting with a name of the tenant's choosing.
        "web.app",
        "firebaseapp.com",
        "netlify.app",
        "vercel.app",
        "pages.dev",
        "github.io",
        # Azure OpenAI resource endpoints (<resource>.openai.azure.com).
        "openai.azure.com",
        # Claude artifacts: each is served from its own sandboxed origin.
        "claudeusercontent.com",
    }
)

# Path-hosted tenant zones: the tenant's name is in the path, not the host.
_TENANT_PATHS: dict[str, re.Pattern[str]] = {
    "storage.googleapis.com": re.compile(r"/+([^/?#]+)"),
    "firebasestorage.googleapis.com": re.compile(r"/+v0/+b/+([^/?#]+)"),
    "sites.google.com": re.compile(r"/+(?:view|site)/+([^/?#]+)"),
}


# The most labels any listed zone has: no longer suffix can match one.
_ZONE_LABELS = max(zone.count(".") + 1 for zone in OWNER_ZONES | TENANT_ZONES)


def zone_depth(official: frozenset[str] = frozenset()) -> int:
    """The most labels a zone can have, counting ``official`` domains."""
    return max(_ZONE_LABELS, max((domain.count(".") + 1 for domain in official), default=0))


def zone_of(host: str, official: frozenset[str] = frozenset()) -> tuple[str, bool] | None:
    """The zone ``host`` is in or under, and whether it is a tenant zone.

    The longest matching suffix wins, so a tenant zone beats the owner zone
    it sits in. ``official`` domains count as owner zones. Only the last
    :func:`zone_depth` labels are tried, so a host of thousands of labels
    costs no more than a short one.
    """
    labels = host.split(".")
    for start in range(max(0, len(labels) - zone_depth(official)), len(labels)):
        suffix = ".".join(labels[start:])
        if suffix in TENANT_ZONES:
            return suffix, True
        if suffix in OWNER_ZONES or suffix in official:
            return suffix, False
    return None


def tenant_name(host: str, zone: str, path: str) -> str:
    """The name a tenant picked in ``zone``: leading labels, else the bucket.

    "" when the host is the zone itself and the path names no tenant.
    """
    if host != zone:
        return host[: -len(zone) - 1]
    pattern = _TENANT_PATHS.get(zone)
    match = pattern.match(path) if pattern else None
    return match[1].lower() if match else ""
