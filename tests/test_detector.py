"""Unit tests. Run with either runner -- no third-party packages needed:

    python -m unittest discover -s tests -v
    python -m pytest -q          # if you have pytest installed
"""
import unittest

from scam_guard import analyse
from scam_guard.cli import main


class PhraseSignals(unittest.TestCase):
    def test_seed_phrase_request_is_high(self):
        v = analyse("DM me your seed phrase to verify your wallet https://metamask-verify.xyz")
        self.assertEqual(v.level, "high")
        self.assertGreaterEqual(v.score, 60)

    def test_normal_message_is_low(self):
        v = analyse("gm everyone, AMA starts in 10 minutes!")
        self.assertEqual(v.level, "low")
        self.assertLess(v.score, 30)
        self.assertEqual(v.reasons, [])

    def test_lookalike_characters_normalised(self):
        # Cyrillic 'е' in "seed" must still be caught.
        v = analyse("send your sеed phrase please")
        self.assertGreaterEqual(v.score, 50)

    def test_zero_width_characters_stripped(self):
        v = analyse("seed\u200b phrase")
        self.assertGreaterEqual(v.score, 50)

    def test_safety_announcement_scores_lower(self):
        plain = analyse("never share your seed phrase")
        announced = analyse("admin will never DM you; never share your seed phrase")
        self.assertLess(announced.score, plain.score)

    def test_score_is_capped_at_100(self):
        v = analyse("seed phrase private key double your send 1 get 2 " * 3)
        self.assertEqual(v.score, 100)


class DomainSignals(unittest.TestCase):
    def test_trusted_domain_not_flagged(self):
        v = analyse(
            "claim your airdrop info here https://example.com/airdrop",
            trusted_domains={"example.com"},
        )
        self.assertTrue(all("example.com" not in r for r in v.reasons))

    def test_trusted_subdomain_not_flagged(self):
        v = analyse("docs: https://docs.example.com", trusted_domains={"example.com"})
        self.assertEqual(v.reasons, [])

    def test_brand_impersonation(self):
        v = analyse("login now https://binance-support-login.top")
        self.assertTrue(any("impersonation" in r for r in v.reasons))

    def test_official_brand_domain_not_flagged(self):
        v = analyse("check https://www.binance.com/en")
        self.assertTrue(all("impersonation" not in r for r in v.reasons))

    def test_raw_ip_link(self):
        v = analyse("mint here http://185.220.10.4/claim")
        self.assertTrue(any("raw IP" in r for r in v.reasons))

    def test_punycode_domain(self):
        v = analyse("login https://xn--metamsk-9we.com")
        self.assertTrue(any("punycode" in r for r in v.reasons))

    def test_userinfo_trick(self):
        v = analyse("official https://metamask.com@evil.example/login")
        self.assertTrue(any("userinfo" in r for r in v.reasons))

    def test_url_shortener(self):
        v = analyse("airdrop details https://bit.ly/3xYz")
        self.assertTrue(any("shortener" in r for r in v.reasons))

    def test_link_flooding(self):
        v = analyse("a https://a.example b https://b.example c https://c.example")
        self.assertTrue(any("links in one message" in r for r in v.reasons))


class VerdictAndCli(unittest.TestCase):
    def test_to_dict_is_json_ready(self):
        import json

        payload = json.dumps(analyse("free mint https://x.example").to_dict())
        self.assertIn('"level"', payload)

    def test_cli_exit_code_high_risk(self):
        self.assertEqual(main(["send your seed phrase to verify your wallet"]), 2)

    def test_cli_exit_code_low_risk(self):
        self.assertEqual(main(["gm everyone"]), 0)


if __name__ == "__main__":
    unittest.main()
