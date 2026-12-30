"""Command-line interface: check a message without writing any code.

Examples
--------
    python -m scam_guard "DM me your seed phrase to verify your wallet"
    python -m scam_guard --json --trusted example.com "official: https://example.com"
    echo "free mint, claim your airdrop" | python -m scam_guard -

Exit codes: 0 = low/medium risk, 2 = high risk (so shell scripts and CI
can gate on it), 1 = usage error.
"""
from __future__ import annotations

import argparse
import json
import sys

from .detector import analyse


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="scam-guard",
        description="Score a chat message for scam risk (0-100) and explain why.",
    )
    parser.add_argument("message", nargs="*", help="message text, or '-' to read stdin")
    parser.add_argument(
        "--trusted",
        action="append",
        default=[],
        metavar="DOMAIN",
        help="official domain to exempt from domain checks (repeatable)",
    )
    parser.add_argument("--json", action="store_true", help="print the verdict as JSON")
    args = parser.parse_args(argv)

    text = " ".join(args.message).strip()
    if text == "-" or not text:
        text = sys.stdin.read().strip()
    if not text:
        parser.error("no message given")

    verdict = analyse(text, trusted_domains=set(args.trusted))
    if args.json:
        print(json.dumps(verdict.to_dict(), indent=2))
    else:
        print(f"score: {verdict.score}/100  level: {verdict.level}")
        for reason in verdict.reasons:
            print(f"  - {reason}")
        if not verdict.reasons:
            print("  - no scam signals found")
    return 2 if verdict.level == "high" else 0


if __name__ == "__main__":
    raise SystemExit(main())
