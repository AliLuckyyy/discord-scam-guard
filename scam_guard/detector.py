"""Heuristic scam-message detector for Discord/Telegram community moderation.

Pure standard library, no network calls, deterministic and unit-testable.
Returns a risk score with human-readable reasons a moderator can act on.
"""
from __future__ import annotations
import re, unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlparse

SCAM_PHRASES = {
    "seed phrase": 50, "recovery phrase": 50, "private key": 50,
    "connect your wallet to claim": 45, "claim your airdrop": 35,
    "free mint": 25, "double your": 40, "send 1 get 2": 50,
    "guaranteed profit": 35, "dm me for": 15, "admin will never dm": -20,
    "verify your wallet": 40, "validate your wallet": 45,
    "sync your wallet": 45, "giveaway ends": 20,
}
SUSPICIOUS_TLDS = {".xyz", ".top", ".click", ".buzz", ".gq", ".tk", ".ml", ".cf"}
BRANDS = ["binance", "coinbase", "metamask", "opensea", "uniswap", "telegram", "discord"]
URL_RE = re.compile(r"https?://[^\s<>()]+|www\.[^\s<>()]+", re.I)
# Cyrillic/Greek lookalikes commonly used to fake brand names
LOOKALIKES = str.maketrans("аеорсхуіјѕАЕОРСХУ", "aeopcxyijsAEOPCXY")

@dataclass
class Verdict:
    score: int
    level: str
    reasons: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)

def _normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(LOOKALIKES)
    return re.sub(r"[\u200b-\u200f\ufeff]", "", text).lower()

def analyse(message: str, *, trusted_domains: set[str] | None = None) -> Verdict:
    trusted = {d.lower() for d in (trusted_domains or set())}
    text = _normalise(message)
    score, reasons = 0, []
    for phrase, weight in SCAM_PHRASES.items():
        if phrase in text:
            score += weight
            if weight > 0:
                reasons.append(f"scam phrase: '{phrase}' (+{weight})")
    urls = URL_RE.findall(message)
    for raw in urls:
        host = (urlparse(raw if "://" in raw else "https://" + raw).hostname or "").lower()
        if host in trusted or any(host.endswith("." + d) for d in trusted):
            continue
        if any(host.endswith(t) for t in SUSPICIOUS_TLDS):
            score += 25; reasons.append(f"suspicious TLD: {host} (+25)")
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
            score += 30; reasons.append(f"raw IP link: {host} (+30)")
        if "xn--" in host:
            score += 30; reasons.append(f"punycode domain: {host} (+30)")
        for brand in BRANDS:
            if brand in host and not host.endswith(brand + ".com"):
                score += 35; reasons.append(f"brand impersonation: {host} (+35)"); break
        if host.count("-") >= 3:
            score += 10; reasons.append(f"hyphen-stuffed domain: {host} (+10)")
    if len(urls) >= 3:
        score += 15; reasons.append(f"{len(urls)} links in one message (+15)")
    if message.count("!") >= 5:
        score += 5; reasons.append("excessive exclamation marks (+5)")
    score = max(0, min(100, score))
    level = "high" if score >= 60 else "medium" if score >= 30 else "low"
    return Verdict(score=score, level=level, reasons=reasons, urls=urls)
