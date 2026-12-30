# Discord Scam Guard

A small, dependency-free scam-message detector for Discord and Telegram
community moderators. It scores a message from 0 to 100 and explains
*why* in plain language, so a mod can act in seconds instead of guessing.

Built from real moderation patterns: fake giveaways, "verify your wallet"
phishing, seed-phrase requests, brand-impersonation domains, punycode and
raw-IP links, and Cyrillic lookalike characters used to fake brand names.

## Quick start

```python
from scam_guard import analyse

verdict = analyse("DM me your seed phrase to verify your wallet https://metamask-verify.xyz")
print(verdict.score, verdict.level)
print(verdict.reasons)
# 100 high
# ["scam phrase: 'seed phrase' (+50)", "scam phrase: 'verify your wallet' (+40)",
#  "suspicious TLD: metamask-verify.xyz (+25)", "brand impersonation: metamask-verify.xyz (+35)"]
```

Trusted domains are never flagged:

```python
analyse("Official link: https://example.com/airdrop", trusted_domains={"example.com"})
```

## Discord integration

`examples/discord_cog.py` is a ready discord.py cog that deletes
high-risk messages and reports the reasons to a mod-log channel. The
detector itself is pure standard-library Python with no Discord
dependency, so the same code drops into a Telegram bot unchanged.

## Scoring

| Score | Level | Suggested action |
|---|---|---|
| 60-100 | high | delete + warn/ban |
| 30-59 | medium | flag for mod review |
| 0-29 | low | allow |

## Tests

```bash
python -m pytest -q
```

## Based on

The cog structure follows
[kkrypt0nn/Python-Discord-Bot-Template](https://github.com/kkrypt0nn/Python-Discord-Bot-Template)
(MIT), a project I also contribute to. The detector, scoring rules and
tests are new work written for community moderation.

## License

MIT
