"""Interface translation: catalogs, switcher, rendering in Kannada and Hindi."""
import json
import glob
import os
import re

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
