# Discord Scam Guard

[![tests](https://github.com/AliLuckyyy/discord-scam-guard/actions/workflows/tests.yml/badge.svg)](https://github.com/AliLuckyyy/discord-scam-guard/actions/workflows/tests.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)

**An explainable, dependency-free scam-message detector for Discord and
Telegram community moderators.**

Every crypto community mod knows the pattern: a fake "support admin"
drops a *verify your wallet* link, a giveaway that ends in 10 minutes,
a MetaMask lookalike domain. The damage is done in the minutes before a
human sees it. Discord Scam Guard scores every message from **0 to 100**
and — more importantly — explains *why*, in plain language a moderator
can act on and defend:

```text
$ python -m scam_guard "DM me your seed phrase to verify your wallet https://metamask-verify.xyz"
score: 100/100  level: high
  - scam phrase: 'seed phrase' (+50)
  - scam phrase: 'verify your wallet' (+40)
  - suspicious TLD: metamask-verify.xyz (+25)
  - brand impersonation: metamask-verify.xyz (+35)
```

## Why heuristics, and why explainable?

Most moderation bots either match a fixed word list (trivially evaded
with lookalike characters) or call an opaque ML/reputation API (slow,
paid, sends your community's private messages to a third party, and
gives mods a number they cannot justify to an angry member).

This project takes the middle path used by production anti-abuse
systems — **weighted, transparent signals** — sized for a community bot:

- **Explainable:** every point of risk carries a human-readable reason,
  ready to paste into a mod-log.
- **Private:** pure standard-library Python, zero network calls. Nothing
  leaves your bot process.
- **Fast and free:** one deterministic pass per message; no API keys,
  no rate limits, no per-message cost.
- **Evasion-resistant:** text is Unicode-normalised before matching, so
  Cyrillic lookalikes (`sеed phrase` with a Cyrillic `е`) and zero-width
  characters do not slip past the filter.

## How it works

```mermaid
flowchart LR
    A[Incoming message] --> B[Unicode normalisation<br/>lookalikes + zero-width stripped]
    B --> C[Phrase signals<br/>weighted scam vocabulary]
    A --> D[Domain signals<br/>TLD, IP, punycode, shortener,<br/>userinfo trick, brand impersonation]
    A --> E[Behavioural signals<br/>link flooding, shouting]
    C --> F[Weighted score 0-100<br/>+ reasons]
    D --> F
    E --> F
    F --> G{Level}
    G -->|high ≥ 60| H[Delete + warn/ban]
    G -->|medium 30-59| I[Flag for mod review]
    G -->|low < 30| J[Allow]
```

Three signal families are combined:

| Family | Examples | Weight |
|---|---|---|
| Phrase | `seed phrase`, `private key` | +50 |
| Phrase | `verify your wallet`, `double your` | +40 |
| Phrase | `claim your airdrop`, `guaranteed profit` | +35 |
| Domain | brand name in a non-official domain | +35 |
| Domain | raw-IP link, punycode (`xn--…`) | +30 |
| Domain | suspicious TLD (`.xyz`, `.top`, `.click`, …), userinfo trick (`https://metamask.com@evil.example`) | +25 |
| Domain | URL shortener, hyphen-stuffed domain | +10 |
| Behaviour | 3+ links in one message | +15 |

One deliberate detail: genuine safety announcements use the same words
as scammers, so *"admin will never DM"* **subtracts** 20 points. A
pinned safety post should not trip its own filter.

## Quick start

No installation is required to try it — clone and run:

```bash
git clone https://github.com/AliLuckyyy/discord-scam-guard.git
cd discord-scam-guard
python -m scam_guard "free mint! claim your airdrop https://bit.ly/3xYz"
```

Or install it as a package (Python 3.10+):

```bash
pip install .
scam-guard --json "gm everyone, AMA starts in 10 minutes!"
```

```json
{
  "score": 0,
  "level": "low",
  "reasons": [],
  "urls": []
}
```

The CLI exits with code `2` on high-risk messages, so shell scripts and
CI jobs can gate on it. Use `--trusted DOMAIN` (repeatable) to exempt
your official domains, or pipe a message in with `-`.

### As a library

```python
from scam_guard import analyse

verdict = analyse(
    "DM me your seed phrase to verify your wallet https://metamask-verify.xyz",
    trusted_domains={"yourproject.com"},   # official links are never domain-flagged
)

verdict.score    # 100
verdict.level    # "high"
verdict.reasons  # ["scam phrase: 'seed phrase' (+50)", ...]
verdict.to_dict()  # JSON-ready dict for mod-logs and dashboards
```

Trusted domains are exempt from *domain* signals only. Phrase signals
still apply, so a compromised official link cannot whitewash a
seed-phrase request.

## Discord integration

[`examples/discord_cog.py`](examples/discord_cog.py) is a ready
[discord.py](https://discordpy.readthedocs.io/) cog: it deletes
high-risk messages and posts the score plus reasons to your mod-log
channel. The detector itself has no Discord dependency, so the same
`analyse()` call drops into a Telegram bot (aiogram, python-telegram-bot)
unchanged — moderation logic stays platform-agnostic, only the
delete/report glue differs.

## Scoring and suggested actions

| Score | Level | Suggested action |
|---|---|---|
| 60–100 | `high` | delete + warn/ban |
| 30–59 | `medium` | flag for human mod review |
| 0–29 | `low` | allow |

Thresholds are a starting point, not gospel: tune them against a week of
your own mod-log before enabling auto-delete.

## Tests

18 unit tests plus doctests, standard library only — they run anywhere:

```bash
python -m unittest discover -s tests -v   # or: python -m pytest -q
python -m doctest scam_guard/detector.py
```

CI runs the suite on Python 3.10–3.13 for every push and pull request.

## Limitations (honest ones)

- **Heuristics, not magic.** A novel scam with clean vocabulary and a
  clean domain will score low. This is a first line of defence that
  buys mods time, not a replacement for them.
- **English phrase list.** The vocabulary targets English-language
  crypto scams; other languages need their own phrase weights.
- **False positives exist.** Legitimate giveaway posts mention
  "giveaway" too — that is why medium scores go to human review instead
  of auto-delete, and why trusted domains exist.
- **No destination inspection.** Shortened/redirecting URLs are scored
  as-is; the detector never fetches a link (by design — fetching scam
  URLs from your bot is its own risk).

## Roadmap

- [ ] Configurable phrase/brand lists per community (JSON/YAML)
- [ ] Telegram example (aiogram) alongside the Discord cog
- [ ] Optional allow-list for trusted *users* (team accounts)
- [ ] Score-decay for repeat offenders (strike system)

## Based on

The example cog follows the layout of
[kkrypt0nn/Python-Discord-Bot-Template](https://github.com/kkrypt0nn/Python-Discord-Bot-Template)
(MIT), a project I also contribute to. The detector, scoring model, CLI
and tests are new work, built from moderation patterns seen running
Web3 and gaming communities.

## License

MIT — see [LICENSE](LICENSE).
