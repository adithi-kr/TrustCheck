"""Tests for static URL analysis (no network access)."""
import pytest

from trustcheck.services.url_analyzer import UrlAnalyzer


@pytest.fixture()
def ua(cfg):
    return UrlAnalyzer(cfg)


def rules(analysis):
    return {f.rule for f in analysis.findings}


def test_brand_in_non_brand_domain_and_tld(ua):
    r = ua.analyze("http://sbi-kyc-update.xyz")
    assert {"brand_in_domain", "suspicious_tld", "no_https", "path_keywords"} <= rules(r)


def test_official_domain_is_clean(ua):
    r = ua.analyze("https://www.amazon.in/your-orders")
    assert rules(r) == set()


def test_shortener(ua):
    assert "shortener" in rules(ua.analyze("bit.ly/abc123"))


def test_ip_address_host(ua):
    assert "ip_host" in rules(ua.analyze("http://192.168.10.5/login"))


def test_at_symbol(ua):
    assert "at_symbol" in rules(ua.analyze("http://www.hdfcbank.com@evil.example/login"))


def test_punycode(ua):
    assert "punycode" in rules(ua.analyze("https://xn--pypal-4ve.com"))


def test_typosquat_and_lookalike(ua):
    assert "typosquat" in rules(ua.analyze("https://hdfcbamk.com"))
    assert rules(ua.analyze("https://netf1ix-billing.com")) & {"brand_in_domain", "typosquat"}
    assert "typosquat" in rules(ua.analyze("https://hdfcbank.xyz"))


def test_many_subdomains_and_long(ua):
    r = ua.analyze("https://secure.login.verify.account.example.com/" + "a" * 80)
    assert {"many_subdomains", "long_url"} <= rules(r)


def test_apk(ua):
    assert "apk_download" in rules(ua.analyze("http://support-help.example/app.apk"))


def test_defanged_display(ua):
    r = ua.analyze("http://evil.example/x")
    assert r.defanged == "hxxp://evil[.]example/x"


def test_accepts_defanged_input(ua):
    r = ua.analyze("hxxp://sbi-kyc-update[.]xyz/login")
    assert "brand_in_domain" in rules(r)


def test_reported_lookup(ua):
    calls = []
    r = ua.analyze("https://bad.example/a/", reported_lookup=lambda u, h: calls.append((u, h)) or 2)
    assert calls == [("bad.example/a", "bad.example")]
    assert r.reported_count == 2 and "reported" in rules(r)


def test_extract_urls_ignores_emails_and_amounts():
    found = UrlAnalyzer.extract_urls("Mail a@b.com, pay Rs 1.500 at www.example.com/pay or http://x.example")
    assert "www.example.com/pay" in found and "http://x.example" in found
    assert not any("@" in u for u in found)


def test_db_rule_override(cfg):
    ua = UrlAnalyzer(cfg, [{"pattern": "no_https", "risk_weight": 1, "explanation": "custom"}])
    f = [f for f in ua.analyze("http://example.com").findings if f.rule == "no_https"][0]
    assert f.weight == 1 and f.explanation == "custom"
