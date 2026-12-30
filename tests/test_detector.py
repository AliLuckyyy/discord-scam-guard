from scam_guard import analyse

def test_seed_phrase_request_is_high():
    v = analyse("DM me your seed phrase to verify your wallet https://metamask-verify.xyz")
    assert v.level == "high" and v.score >= 60

def test_normal_message_is_low():
    v = analyse("gm everyone, AMA starts in 10 minutes!")
    assert v.level == "low" and v.score < 30

def test_trusted_domain_not_flagged():
    v = analyse("claim your airdrop info here https://example.com/airdrop", trusted_domains={"example.com"})
    assert all("example.com" not in r for r in v.reasons)

def test_brand_impersonation():
    v = analyse("login now https://binance-support-login.top")
    assert any("impersonation" in r for r in v.reasons)

def test_lookalike_characters_normalised():
    # Cyrillic 'е' in "seed" should still be caught after normalisation of phrase text
    v = analyse("send your sеed phrase please")
    assert v.score >= 50
