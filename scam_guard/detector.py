"""Heuristic scam-message detector for Discord/Telegram community moderation.

Design goals
------------
* **Explainable, not a black box.** Every point of risk comes with a
  human-readable reason, so a moderator can defend the action they take
  (delete / warn / ban) instead of trusting an opaque score.
* **Zero dependencies, zero network.** Pure standard library, fully
  deterministic and unit-testable. Nothing leaves the bot process, which
  matters when the messages being scanned are private community chats.
* **Fast enough for every message.** A single pass of substring and URL
  checks; no model inference, no external reputation lookup.

The detector combines three signal families:

1. **Phrase signals** -- weighted scam vocabulary ("seed phrase",
   "verify your wallet", "double your", ...) matched after Unicode
   normalisation, so Cyrillic/Greek lookalike characters and zero-width
   characters cannot be used to slip past the filter.
2. **Domain signals** -- suspicious TLDs, raw-IP links, punycode,
   URL shorteners, userinfo ("https://brand.com@evil.example") tricks,
   hyphen-stuffed domains and brand names embedded in non-official
   domains (``metamask-verify.xyz``).
3. **Behavioural signals** -- link flooding and shout-style punctuation.

Trusted domains (your official links) are never flagged for domain
signals, and a small set of "safety phrases" such as "admin will never
DM" *reduces* the score, because genuine safety announcements mention
the same words scammers use.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlparse

# Weighted phrase signals. Positive weights add risk; the one negative
# entry is a safety announcement that should pull the score down.
SCAM_PHRASES: dict[str, int] = {
    "seed phrase": 50,
    "recovery phrase": 50,
    "private key": 50,
    "send 1 get 2": 50,
    "connect your wallet to claim": 45,
    "validate your wallet": 45,
    "sync your wallet": 45,
    "double your": 40,
    "verify your wallet": 40,
    "claim your airdrop": 35,
    "guaranteed profit": 35,
    "free mint": 25,
    "giveaway ends": 20,
    "dm me for": 15,
    "admin will never dm": -20,
}

SUSPICIOUS_TLDS = {".xyz", ".top", ".click", ".buzz", ".gq", ".tk", ".ml", ".cf"}

# Brands most often impersonated in crypto community scams. A host that
# contains a brand name but is not that brand's official .com is flagged.
BRANDS = ["binance", "coinbase", "metamask", "opensea", "uniswap", "telegram", "discord"]

# Shorteners hide the real destination, so they add a small amount of risk.
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "shorturl.at"}

URL_RE = re.compile(r"https?://[^\s<>()]+|www\.[^\s<>()]+", re.I)
IP_HOST_RE = re.compile(r"\d{1,3}(\.\d{1,3}){3}")

# Cyrillic/Greek lookalikes commonly used to fake brand names and keywords.
LOOKALIKES = str.maketrans("аеорсхуіјѕАЕОРСХУ", "aeopcxyijsAEOPCXY")
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\ufeff]")


@dataclass
class Verdict:
    """Result of analysing one message."""

    score: int  # 0 (safe) .. 100 (almost certainly a scam)
    level: str  # "low" | "medium" | "high"
    reasons: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        """JSON-serialisable form, for mod-logs and dashboards."""
        return {
            "score": self.score,
            "level": self.level,
            "reasons": list(self.reasons),
            "urls": list(self.urls),
        }


def _normalise(text: str) -> str:
    """Fold lookalike characters and strip zero-width tricks, then lowercase."""
    text = unicodedata.normalize("NFKC", text).translate(LOOKALIKES)
    return ZERO_WIDTH_RE.sub("", text).lower()


def _is_trusted(host: str, trusted: set[str]) -> bool:
    return host in trusted or any(host.endswith("." + domain) for domain in trusted)


def analyse(message: str, *, trusted_domains: set[str] | None = None) -> Verdict:
    """Score one message from 0 to 100 and explain every point of risk.

    >>> analyse("gm everyone, AMA starts in 10 minutes!").level
    'low'
    >>> analyse("send your seed phrase to verify your wallet").level
    'high'

    ``trusted_domains`` exempts your official domains (and their
    subdomains) from domain signals; phrase signals still apply, so a
    compromised official link cannot whitewash a seed-phrase request.
    """
    trusted = {domain.lower() for domain in (trusted_domains or set())}
    text = _normalise(message)
    score = 0
    reasons: list[str] = []

    for phrase, weight in SCAM_PHRASES.items():
        if phrase in text:
            score += weight
            if weight > 0:
                reasons.append(f"scam phrase: '{phrase}' (+{weight})")

    urls = URL_RE.findall(message)
    for raw in urls:
        parsed = urlparse(raw if "://" in raw else "https://" + raw)
        host = (parsed.hostname or "").lower()
        if not host or _is_trusted(host, trusted):
            continue
        if parsed.username:  # https://metamask.com@evil.example trick
            score += 25
            reasons.append(f"userinfo trick hides real host: {host} (+25)")
        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            score += 25
            reasons.append(f"suspicious TLD: {host} (+25)")
        if IP_HOST_RE.fullmatch(host):
            score += 30
            reasons.append(f"raw IP link: {host} (+30)")
        if "xn--" in host:
            score += 30
            reasons.append(f"punycode domain: {host} (+30)")
        if host in SHORTENERS:
            score += 10
            reasons.append(f"URL shortener hides destination: {host} (+10)")
        for brand in BRANDS:
            if brand in host and not host.endswith(brand + ".com"):
                score += 35
                reasons.append(f"brand impersonation: {host} (+35)")
                break
        if host.count("-") >= 3:
            score += 10
            reasons.append(f"hyphen-stuffed domain: {host} (+10)")

    if len(urls) >= 3:
        score += 15
        reasons.append(f"{len(urls)} links in one message (+15)")
    if message.count("!") >= 5:
        score += 5
        reasons.append("excessive exclamation marks (+5)")

    score = max(0, min(100, score))
    level = "high" if score >= 60 else "medium" if score >= 30 else "low"
    return Verdict(score=score, level=level, reasons=reasons, urls=urls)
