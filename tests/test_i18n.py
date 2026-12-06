"""Interface translation: catalogs, switcher, rendering in Kannada and Hindi."""
import json
import glob
import os
import re
from html import unescape

import pytest

from trustcheck import i18n
from trustcheck.i18n_extract import missing

PAGES = ["/", "/check/", "/call/", "/payment/", "/loan/", "/community/", "/community/report", "/insights/",
         "/safety/", "/safety/shared-otp-or-pin", "/safety/upi-collect-request-scam"]
TRANSLATIONS = os.path.join(os.path.dirname(i18n.__file__), "translations")


def use(client, code):
    client.set_cookie("lang", code)
    return client


@pytest.mark.parametrize("code", ["kn", "hi"])
def test_catalog_is_complete(code):
    gaps = missing(code)
    assert gaps == [], f"{len(gaps)} untranslated strings for {code}, e.g. {gaps[:5]} – run python -m trustcheck.i18n_extract"


def test_placeholders_and_tags_survive_translation():
    for path in glob.glob(os.path.join(TRANSLATIONS, "*", "*.json")):
        with open(path, encoding="utf-8") as fh:
            for key, value in json.load(fh).items():
                assert sorted(set(re.findall(r"%\(\w+\)s|%%", key))) == sorted(set(re.findall(r"%\(\w+\)s|%%", value))), (path, key)
                assert sorted(re.findall(r"</?\w+", key)) == sorted(re.findall(r"</?\w+", value)), (path, key)


@pytest.mark.parametrize("code, sample", [("kn", "ವಂಚನೆ ಪರಿಶೀಲನೆ"), ("hi", "स्कैम जाँच")])
def test_every_page_renders_translated(client, code, sample):
    use(client, code)
    for path in PAGES:
        r = client.get(path)
        assert r.status_code == 200, path
        html = r.get_data(as_text=True)
        assert f'<html lang="{code}">' in html, path
        assert sample in html, path  # translated nav label
        assert "TrustCheck gives guidance, not legal" not in html, path


def test_language_switch_sets_cookie_and_redirects(client):
    r = client.get("/lang/kn?next=/check/")
    assert r.status_code == 302 and r.headers["Location"].endswith("/check/")
    assert "lang=kn" in r.headers["Set-Cookie"] and "HttpOnly" in r.headers["Set-Cookie"]
    assert '<html lang="kn">' in client.get("/check/").get_data(as_text=True)


@pytest.mark.parametrize("target", ["https://evil.example/", "//evil.example/", "/\\evil.example", "javascript:alert(1)"])
def test_language_switch_blocks_open_redirect(client, target):
    r = client.get("/lang/hi", query_string={"next": target})
    assert r.headers["Location"] in ("/", "http://localhost/")


def test_unknown_language_is_ignored(client):
    r = client.get("/lang/xx?next=/")
    assert "Set-Cookie" not in r.headers
    use(client, "xx")
    assert '<html lang="en">' in client.get("/").get_data(as_text=True)


def test_scam_result_in_hindi(client):
    use(client, "hi")
    r = client.post("/check/", data={"message": "Dear customer, your KYC has expired. Share OTP now: http://sbi-kyc-update.xyz"})
    html = r.get_data(as_text=True)
    assert "ज़्यादा जोखिम" in html  # "High risk"
    assert "OTP / PIN / पासवर्ड की माँग" in html  # category name
    assert "इसके आख़िर में “.xyz” है" in html  # formatted URL finding, matched by pattern
    assert "Dear customer, your KYC has expired" in html  # the user's own text is never translated


def test_call_result_in_kannada(client):
    use(client, "kn")
    r = client.post("/call/", data={"transcript": "You are under digital arrest. Do not tell anyone.",
                                    "context": ["stay_on_call"]})
    html = r.get_data(as_text=True)
    assert "ಹೆಚ್ಚಿನ ಅಪಾಯ" in html and "ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್" in html
    assert "ನೀವು ತಿಳಿಸಿದ್ದು" in html  # "You told us" (checkbox signal)


def test_validation_and_error_pages_translated(client):
    use(client, "kn")
    r = client.post("/check/", data={"message": " "})
    assert "ಪರಿಶೀಲಿಸಲು ಸಂದೇಶ ಅಥವಾ ಲಿಂಕ್ ಪೇಸ್ಟ್ ಮಾಡಿ." in r.get_data(as_text=True)
    r = client.get("/no-such-page")
    assert r.status_code == 404 and "ಪುಟ ಸಿಗಲಿಲ್ಲ" in r.get_data(as_text=True)


def test_responses_vary_on_cookie(client):
    assert "Cookie" in client.get("/").headers.get("Vary", "")


def test_languages_can_be_switched_off():
    from trustcheck import create_app

    from config import TestingConfig
    TestingConfig.ENABLE_LANGUAGES = False
    try:
        client = create_app("testing").test_client()
        use(client, "hi")
        html = client.get("/").get_data(as_text=True)
        assert '<html lang="en">' in html and "हिन्दी" not in html
    finally:
        TestingConfig.ENABLE_LANGUAGES = True


def test_untranslated_text_falls_back_to_english(app):
    with app.test_request_context(headers={"Cookie": "lang=kn"}):
        assert i18n.gettext("A sentence nobody has translated.") == "A sentence nobody has translated."
        assert i18n.gettext("Low risk") == "ಕಡಿಮೆ ಅಪಾಯ"


# ---------------------------------------------------------------- phase 2

def test_payment_result_in_hindi_keeps_values(client):
    use(client, "hi")
    r = client.post("/payment/", data={"expected_name": "Rohit Sharma", "shown_name": "Rohlt Sharrna",
                                       "expected_id": "rohit.sharma@okaxis", "shown_id": "rohit.sharma@okaxls",
                                       "expected_amount": "500", "shown_amount": "5000",
                                       "source": "qr", "intent": "pay", "purpose": "personal"})
    html = unescape(r.get_data(as_text=True))
    assert "मिलता-जुलता नकली नाम" in html  # "Look-alike name"
    assert "'Rohlt Sharrna' मिलते-जुलते अक्षरों से 'Rohit Sharma' की नकल करता है" in html
    assert "आप ₹500.00 की उम्मीद कर रहे थे, लेकिन रिक्वेस्ट ₹5,000.00 की है।" in html
    assert "भुगतान न करें।" in html  # first next step
    assert "Look-alike name" not in html


def test_payment_names_are_escaped_inside_translations(client):
    use(client, "kn")
    r = client.post("/payment/", data={"expected_name": "Rohit", "shown_name": "<b>Rohit</b>",
                                       "source": "qr", "intent": "pay", "purpose": "personal"})
    html = r.get_data(as_text=True)
    assert "<b>Rohit</b>" not in html and "&lt;b&gt;Rohit&lt;/b&gt;" in html


def test_loan_result_in_kannada(client):
    use(client, "kn")
    r = client.post("/loan/", data={"amount": "5000", "processing_fee": "1000", "other_charges": "0",
                                    "total_repayment": "6500", "duration_value": "7", "duration_unit": "days",
                                    "frequency": "one_time", "permissions": ["contacts"]})
    html = r.get_data(as_text=True)
    assert "ಹಲವು ಆತಂಕಕಾರಿ ಷರತ್ತುಗಳು" in html  # summary level
    assert "ಕೇವಲ 7 ದಿನಗಳಲ್ಲಿ ನೀವು ₹2,500 ಹೆಚ್ಚು ಪಾವತಿಸುತ್ತೀರಿ (ನಿಮಗೆ ಸಿಗುವ ಮೊತ್ತದ 62.5%)." in html
    assert "ಆ್ಯಪ್ ಕಾಂಟ್ಯಾಕ್ಟ್‌ಗಳ ಪ್ರವೇಶ ಕೇಳುತ್ತದೆ" in html  # permission title
    assert "Key Fact Statement (KFS)" in html and "Ask for the Key Fact" not in html


def test_loan_error_message_translated(client):
    use(client, "hi")
    r = client.post("/loan/", data={"amount": "1000", "processing_fee": "1000", "total_repayment": "1500",
                                    "duration_value": "7", "duration_unit": "days", "frequency": "one_time"})
    assert "फ़ीस और शुल्क लोन राशि के बराबर या उससे ज़्यादा हैं।" in r.get_data(as_text=True)


@pytest.mark.parametrize("code, title, body", [
    ("hi", "UPI कलेक्ट-रिक्वेस्ट स्कैम", "पैसे पाने के लिए कभी UPI PIN न डालें"),
    ("kn", "UPI ಕಲೆಕ್ಟ್-ರಿಕ್ವೆಸ್ಟ್ ವಂಚನೆ", "ಹಣ ಪಡೆಯಲು ಎಂದಿಗೂ UPI PIN ಹಾಕಬೇಡಿ"),
])
def test_safety_article_translated(client, code, title, body):
    use(client, code)
    html = client.get("/safety/upi-collect-request-scam").get_data(as_text=True)
    assert title in html and body in html
    assert "A UPI collect request is a request for you to PAY" not in html


def test_safety_checklist_and_index_translated(client):
    use(client, "kn")
    html = client.get("/safety/shared-otp-or-pin").get_data(as_text=True)
    assert "ತಕ್ಷಣ ನಿಮ್ಮ ಬ್ಯಾಂಕ್‌ಗೆ ಕರೆ ಮಾಡಿ" in html and "Call your bank immediately" not in html
    html = client.get("/safety/").get_data(as_text=True)
    assert "ನಕಲಿ KYC ಅಪ್‌ಡೇಟ್ ಮೆಸೇಜ್‌ಗಳು" in html and "Fake KYC update messages" not in html


def test_dates_use_local_month_names(app):
    from datetime import date
    with app.test_request_context(headers={"Cookie": "lang=hi"}):
        assert i18n.date_local(date(2026, 11, 23)) == "23 नव॰ 2026"
    with app.test_request_context():
        assert i18n.date_local(date(2026, 11, 23)) == "23 Nov 2026"


def test_edited_article_falls_back_to_english(app, client):
    """Admin edits to an article show in English until the catalog is updated – never a stale translation."""
    from trustcheck.models import AwarenessResource, db
    with app.app_context():
        r = AwarenessResource.query.filter_by(slug="qr-code-scams").first()
        r.title = "QR code scams (updated)"
        db.session.commit()
    use(client, "hi")
    assert "QR code scams (updated)" in client.get("/safety/qr-code-scams").get_data(as_text=True)
