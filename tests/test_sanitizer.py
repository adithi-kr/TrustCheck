"""Tests for redaction, masking, defanging and hashing."""
from trustcheck.services import sanitizer as s


def test_redacts_otp_card_aadhaar_pan_email_names():
    text = ("My OTP is 482913. Card 4111 1111 1111 1111, Aadhaar 2345 6789 0123, PAN ABCDE1234F, "
            "mail me at someone@example.com. Caller said his name is Ramesh Kumar and Mr. Suresh Patel. CVV 123.")
    out = s.redact_text(text)
    for secret in ["482913", "4111 1111 1111 1111", "2345 6789 0123", "ABCDE1234F", "someone@example.com",
                   "Ramesh Kumar", "Suresh Patel", "CVV 123"]:
        assert secret not in out.text, secret
    assert {"otp", "card", "aadhaar", "pan", "email", "name", "cvv"} <= set(out.redactions)


def test_otp_before_word():
    assert "771205" not in s.redact_text("771205 is your OTP for login").text


def test_masks_phone_and_upi_but_keeps_amounts():
    out = s.redact_text("Call 9876543210 or pay rahul.k@okaxis Rs 2500").text
    assert "98XXXXX210" in out and "ra***@okaxis" in out and "2500" in out


def test_account_number_near_word():
    assert "123456789012" not in s.redact_text("my account no 123456789012").text


def test_luhn():
    assert s.luhn_valid("4111111111111111")
    assert not s.luhn_valid("4111111111111112")


def test_mask_helpers():
    assert s.mask_phone("+91 98000 00210") == "98XXXXX210"
    assert s.mask_upi("refund.help@ybl") == "re***@ybl"
    assert s.defang_url("https://evil.example/x") == "hxxps://evil[.]example/x"


def test_sanitize_description_defangs_urls():
    out = s.sanitize_description("visit http://bad.example/login now").text
    assert "hxxp://bad[.]example/login" in out and "http://" not in out


def test_prepare_report_hash_is_stable_and_salted():
    a = s.prepare_report("Fake KYC link reported", "http://Bad.example/login/", "salt1")
    b = s.prepare_report("Another", "bad.example/login", "salt1")
    c = s.prepare_report("Another", "bad.example/login", "salt2")
    assert a.indicator_type == "url" and a.indicator_domain == "bad.example"
    assert a.indicator_hash == b.indicator_hash != c.indicator_hash
    assert a.indicator_masked == "hxxp://bad[.]example/login"


def test_detect_indicator_types():
    assert s.detect_indicator_type("9876543210") == "phone"
    assert s.detect_indicator_type("abc@ybl") == "upi"
    assert s.detect_indicator_type("abc@example.com") == "email"
    assert s.detect_indicator_type("bit.ly/x") == "url"
    assert s.detect_indicator_type("") == "none"
