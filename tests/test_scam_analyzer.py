"""Tests for the rule-based scam analyser."""
import os

from trustcheck.db import load_sample_messages
from trustcheck.services.scam_analyzer import HIGH, LOW, MEDIUM, highlight, normalize_text

from conftest import SEED_DIR

ACCEPTANCE = ("Dear customer, your SBI KYC has expired. Update now at http://sbi-kyc-update.xyz or your "
              "account will be blocked in 24 hrs. Share OTP to verify.")


def test_acceptance_message_is_high_with_explanations(analyzer):
    result = analyzer.analyze(ACCEPTANCE)
    assert result.level == HIGH
    assert len(result.signals) >= 5
    assert all(s.explanation for s in result.signals)
    cats = set(result.categories)
    assert {"Credential request", "KYC threat", "Urgency", "Suspicious link"} <= cats
    assert result.actions and "OTP" in result.actions[0]  # credential advice first
    assert "shared-otp-or-pin" in result.help_links


def test_genuine_debit_alert_is_low(analyzer):
    msg = ("Rs.2,500.00 debited from A/c XX1234 on 12-11-26 to VPA grocerystore@okaxis (UPI Ref No 432109876543). "
           "Not you? Call the number on your card. -SBI")
    assert analyzer.analyze(msg).level == LOW


def test_otp_delivery_with_do_not_share_is_not_high(analyzer):
    for msg in [
        "482913 is your OTP for txn of Rs 1,250.00 at AMAZON on HDFC Bank card XX4321. Do not share this OTP with anyone.",
        "Your OTP for login is 771205. Never share your OTP, PIN or password with anyone.",
        "Never share your card details, CVV, OTP or UPI PIN with anyone. Bank officials will never ask for them.",
    ]:
        result = analyzer.analyze(msg)
        assert result.level == LOW, (msg, result.signals)


def test_sample_set_accuracy_and_no_legit_high(analyzer):
    rows = load_sample_messages(SEED_DIR)
    assert len(rows) == 60
    correct = 0
    for row in rows:
        level = analyzer.analyze(row["text"]).level
        if row["label"] == "legit":
            assert level != HIGH, row["text"]
            correct += level == LOW
        else:
            correct += level == HIGH
    accuracy = correct / len(rows)
    assert accuracy >= 0.85, f"accuracy {accuracy:.0%}"


def test_every_sample_scam_is_at_least_medium(analyzer):
    for row in load_sample_messages(SEED_DIR):
        if row["label"] == "scam":
            assert analyzer.analyze(row["text"]).level in (MEDIUM, HIGH), row["text"]


def test_empty_input(analyzer):
    result = analyzer.analyze("", "")
    assert result.level == LOW and result.score == 0 and result.is_empty


def test_very_long_input_is_truncated_and_fast(analyzer, cfg):
    msg = ("hello friend " * 2000) + "share your OTP now"
    result = analyzer.analyze(msg)
    assert result.score <= cfg["MAX_RISK_SCORE"]  # beyond MAX_MESSAGE_LENGTH is ignored


def test_hinglish_detected(analyzer):
    result = analyzer.analyze("Aapka account block ho jayega. Turant KYC update karein aur OTP batao.")
    assert result.level == HIGH
    assert "Credential request" in result.categories


def test_hinglish_job_scam(analyzer):
    result = analyzer.analyze("Ghar baithe paise kamaye! Rs 500 se 5000 roz. Registration fee sirf Rs 299.")
    assert result.level in (MEDIUM, HIGH)


def test_obfuscation_is_normalised(analyzer):
    assert "kyc" in normalize_text("Your K.Y.C is pending")
    assert "otp" in normalize_text("send 0TP")
    result = analyzer.analyze("Pl3ase sh@re your 0TP to unbl0ck acc0unt")
    assert "Credential request" in result.categories


def test_normalise_keeps_amounts_and_upi_ids():
    text = normalize_text("Pay Rs500 to rahul@okaxis on 12/11")
    assert "rs500" in text and "rahul@okaxis" in text


def test_otp_request_forces_at_least_medium(analyzer):
    assert analyzer.analyze("Please tell me the OTP").level in (MEDIUM, HIGH)
    assert analyzer.analyze("Please tell me the OTP, your account will be blocked").level == HIGH


def test_reported_url_forces_medium_or_high(analyzer):
    result = analyzer.analyze("", "https://reported-site.example/path", reported_lookup=lambda u, h: 3)
    assert "Reported link" in result.categories
    assert result.level in (MEDIUM, HIGH)
    assert any("reported 3 times" in s.explanation for s in result.signals)


def test_language_never_definitive(analyzer):
    for s in analyzer.analyze(ACCEPTANCE).signals:
        assert "definitely" not in s.explanation.lower()


def test_highlight_escapes_html():
    html = str(highlight("<script>alert(1)</script> share otp", ["share otp"]))
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert '<mark class="tc-mark">share otp</mark>' in html


def test_invalid_admin_regex_is_ignored(cfg):
    from trustcheck.services.scam_analyzer import ScamAnalyzer
    bad = [{"pattern": "([", "pattern_type": "regex", "category": "Urgency", "explanation": "x",
            "risk_weight": 10, "recommended_action": "y"}]
    assert ScamAnalyzer(bad, cfg).analyze("hello").level == LOW
