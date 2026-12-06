"""Hindi and Kannada input: native-script rules, folding, boundaries and negation."""
import json
import os
import re

import pytest
from conftest import SEED_DIR

from config import TestingConfig
from trustcheck.services.call_analyzer import analyze_call, load_call_indicators
from trustcheck.services.regional_rules import INDIC_BOUNDARY, load_regional_indicators, prepare_pattern
from trustcheck.services.scam_analyzer import ScamAnalyzer, normalize_text

CFG = {k: getattr(TestingConfig, k) for k in dir(TestingConfig) if k.isupper()}
with open(os.path.join(SEED_DIR, "scam_indicators.json"), encoding="utf-8") as fh:
    BASE = json.load(fh)
MESSAGE_RULES = BASE + load_regional_indicators(SEED_DIR, "message")
CALL_RULES = load_call_indicators(SEED_DIR) + load_regional_indicators(SEED_DIR, "call")
ANALYZER = ScamAnalyzer(MESSAGE_RULES, CFG)


def check(text):
    return ANALYZER.analyze(text)


def check_call(text, context=()):
    return analyze_call(text, list(context), MESSAGE_RULES, CALL_RULES, CFG)


def cats(result):
    return {s.category for s in result.signals}


# ------------------------------------------------------------------ the rule file

def test_every_regional_rule_compiles_and_mirrors_an_english_rule():
    with open(os.path.join(SEED_DIR, "regional_indicators.json"), encoding="utf-8") as fh:
        rows = json.load(fh)
    english = {(r["category"], r["explanation"], r["recommended_action"])
               for name in ("scam_indicators.json", "call_indicators.json")
               for r in json.load(open(os.path.join(SEED_DIR, name), encoding="utf-8"))}
    assert len(rows) > 100
    for row in rows:
        re.compile(prepare_pattern(row["pattern"]), re.I)
        assert row["lang"] in ("hi", "kn") and row["scope"] in ("message", "call")
        # Same text as an English rule, so results are already translated.
        assert (row["category"], row["explanation"], row["recommended_action"]) in english, row["pattern"]


def test_indic_boundary_keeps_vowel_signs_inside_words():
    # Plain \b would split "बताइए" at the vowel sign; the Indic boundary must not.
    assert re.search(INDIC_BOUNDARY + "बताइए" + INDIC_BOUNDARY, "OTP बताइए।")
    assert not re.search(INDIC_BOUNDARY + "बता" + INDIC_BOUNDARY, "बताइए")
    assert re.search(INDIC_BOUNDARY + "ಹೇಳಿ" + INDIC_BOUNDARY, "OTP ಹೇಳಿ.")
    assert not re.search(INDIC_BOUNDARY + "ಹೇಳಿ" + INDIC_BOUNDARY, "ಹೇಳಿದರೆ")


def test_spelling_variants_and_digits_are_folded():
    assert normalize_text("ज़ब्त") == normalize_text("जब्त")
    assert normalize_text("हाँ") == normalize_text("हां")
    assert normalize_text("₹५००० ೧೦") == "₹5000 10"
    assert normalize_text("ಆ್ಯಪ್‌ಗಳು") == "ಆ್ಯಪ್ಗಳು"  # invisible joiner removed


# ---------------------------------------------------------------------- messages

@pytest.mark.parametrize("text, expected", [
    ("प्रिय ग्राहक, आपका केवाईसी अपडेट नहीं है। आपका खाता 24 घंटे में बंद हो जाएगा। तुरंत लिंक पर क्लिक करें और ओटीपी बताइए।",
     {"Credential request", "KYC threat", "Urgency", "Link prompt"}),
    ("बधाई हो! आपने ₹25 लाख की लॉटरी जीत ली है। प्रोसेसिंग फ़ीस ₹5000 भेजें।", {"Reward bait", "Advance fee"}),
    ("घर बैठे रोज़ाना ₹3000 कमाएँ, बस वीडियो लाइक करें।", {"Fake job"}),
    ("पैसे पाने के लिए अपना यूपीआई पिन डालें", {"UPI trick"}),
    ("ಆತ್ಮೀಯ ಗ್ರಾಹಕರೇ, ನಿಮ್ಮ ಕೆವೈಸಿ ಅವಧಿ ಮುಗಿದಿದೆ. ನಿಮ್ಮ ಖಾತೆ ಇಂದು ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ. ತಕ್ಷಣ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಿ ಮತ್ತು OTP ಹೇಳಿ.",
     {"Credential request", "KYC threat", "Urgency", "Link prompt"}),
    ("ಅಭಿನಂದನೆಗಳು! ನೀವು ಲಕ್ಕಿ ಡ್ರಾದಲ್ಲಿ ಬಹುಮಾನ ಗೆದ್ದಿದ್ದೀರಿ. ಪ್ರೊಸೆಸಿಂಗ್ ಶುಲ್ಕ ₹2000 ಪಾವತಿಸಿ.", {"Reward bait", "Advance fee"}),
    ("ಮನೆಯಿಂದಲೇ ಕೆಲಸ, ದಿನಕ್ಕೆ ₹2000 ಗಳಿಸಿ. ಹೋಟೆಲ್ ರೇಟಿಂಗ್ ನೀಡಿ.", {"Fake job"}),
    ("nimma account block aagutte, OTP heli bega", {"Credential request", "Urgency"}),
])
def test_scam_messages_detected(text, expected):
    r = check(text)
    assert expected <= cats(r), cats(r)
    assert r.level in ("Medium", "High")


@pytest.mark.parametrize("text", [
    "आपके खाते में ₹500 जमा हुए। अपना OTP किसी को न बताएं।",
    "OTP किसी के साथ शेयर मत करें। बैंक कभी OTP नहीं माँगता।",
    "ನಿಮ್ಮ ಖಾತೆಗೆ ₹500 ಜಮಾ ಆಗಿದೆ. ನಿಮ್ಮ OTP ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
    "ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ. OTP ಹೇಳಬೇಡಿ.",
    "ನಾಳೆ ಬೆಳಿಗ್ಗೆ 10 ಗಂಟೆಗೆ ಸಭೆ ಇದೆ. ದಯವಿಟ್ಟು ಬನ್ನಿ.",
    "कल शाम 6 बजे मिलते हैं, खाना साथ खाएंगे।",
])
def test_safety_advice_and_everyday_messages_stay_low(text):
    r = check(text)
    assert r.level == "Low", cats(r)
    assert "Credential request" not in cats(r)


def test_otherwise_threat_is_not_mistaken_for_negation():
    # "नहीं तो" means "otherwise" – the request still counts.
    assert "Credential request" in cats(check("अभी OTP बताइए नहीं तो खाता बंद हो जाएगा"))


# ------------------------------------------------------------------------- calls

@pytest.mark.parametrize("text, expected", [
    ("पापा, मैं आपका बेटा बोल रहा हूँ। पुलिस ने पकड़ लिया है, थाने में हूँ। मम्मी को मत बताना, जल्दी पैसे भेज दो।",
     {"Family emergency", "Secrecy demand", "Money demand"}),
    ("आप डिजिटल अरेस्ट में हैं। आपके आधार का मनी लॉन्ड्रिंग में इस्तेमाल हुआ है। वीडियो कॉल पर बने रहें। "
     "पैसे सुरक्षित आरबीआई खाते में ट्रांसफ़र करें।", {"Digital arrest"}),
    ("ಅಪ್ಪಾ, ನಾನು ನಿಮ್ಮ ಮಗ. ಪೊಲೀಸ್ ಠಾಣೆಯಲ್ಲಿ ಇದ್ದೀನಿ. ಅಮ್ಮನಿಗೆ ಹೇಳಬೇಡಿ, ಬೇಗ ಹಣ ಕಳುಹಿಸಿ.",
     {"Family emergency", "Secrecy demand", "Money demand"}),
    ("ನೀವು ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್‌ನಲ್ಲಿದ್ದೀರಿ. ನಿಮ್ಮ ಆಧಾರ್ ಮನಿ ಲಾಂಡರಿಂಗ್‌ಗೆ ಬಳಕೆಯಾಗಿದೆ. ಹಣವನ್ನು ಸುರಕ್ಷಿತ ಆರ್‌ಬಿಐ ಖಾತೆಗೆ ವರ್ಗಾಯಿಸಿ.",
     {"Digital arrest"}),
    ("naanu nimma maga, police station alli iddini, yarigu helbedi, hana kalsi bega",
     {"Family emergency", "Secrecy demand", "Money demand"}),
])
def test_scam_calls_detected(text, expected):
    r = check_call(text)
    assert expected <= cats(r), cats(r)
    assert r.level == "High"


@pytest.mark.parametrize("text", [
    "ಅಮ್ಮಾ, ನಾನು ಊಟಕ್ಕೆ ತಡವಾಗಿ ಬರ್ತೀನಿ. ನೀವು ಊಟ ಮಾಡಿ.",
    "बेटा, मैं शाम को घर आऊँगा, खाना बना लेना।",
])
def test_ordinary_family_calls_stay_low(text):
    assert check_call(text).level == "Low"


# --------------------------------------------------------------------- end to end

def test_kannada_message_through_the_web_form(client):
    client.set_cookie("lang", "kn")
    r = client.post("/check/", data={"message": "ನಿಮ್ಮ ಕೆವೈಸಿ ಅವಧಿ ಮುಗಿದಿದೆ. ತಕ್ಷಣ OTP ಹೇಳಿ."})
    html = r.get_data(as_text=True)
    assert r.status_code == 200
    assert "ಹೆಚ್ಚಿನ ಅಪಾಯ" in html  # High risk, explained in Kannada
    assert "<mark" in html and "OTP ಹೇಳಿ" in html  # the matched Kannada phrase is highlighted


def test_hindi_call_through_the_web_form(client):
    r = client.post("/call/", data={"transcript": "मैं आपका बेटा हूँ, पुलिस ने पकड़ लिया है। किसी को मत बताना, पैसे भेज दो।"})
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and "High risk" in html and "Family emergency" in html


def test_explanations_never_name_a_specific_language_word():
    with open(os.path.join(SEED_DIR, "regional_indicators.json"), encoding="utf-8") as fh:
        for row in json.load(fh):
            assert not re.search(r"Hindi|Hinglish|'turant'|'ghar baithe'", row["explanation"]), row["pattern"]


def test_kannada_urgency_explained_without_hindi_word():
    sig = next(s for s in check("ತಕ್ಷಣ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಿ").signals if s.category == "Urgency")
    assert "turant" not in sig.explanation and "Hindi" not in sig.explanation


def test_matched_text_keeps_the_users_capitals():
    r = check("ತುರ್ತು: ನಿಮ್ಮ KYC ಮಾಹಿತಿ ಅವಧಿ ಮುಗಿದಿದೆ. ತಕ್ಷಣ ನವೀಕರಿಸಿ")
    snippets = {s.snippet for s in r.signals}
    assert "KYC ಮಾಹಿತಿ ಅವಧಿ ಮುಗಿದಿದೆ" in snippets and "kyc ಮಾಹಿತಿ ಅವಧಿ ಮುಗಿದಿದೆ" not in snippets


@pytest.mark.parametrize("code, text", [
    ("kn", "ನೀವು ಈಗಾಗಲೇ ವಿವರ ಹಂಚಿಕೊಂಡಿದ್ದರೆ ಅಥವಾ ಪಾವತಿಸಿದ್ದರೆ, ತಕ್ಷಣ ಸೈಬರ್ ಕ್ರೈಮ್ ಸಹಾಯವಾಣಿ 1930"),
    ("hi", "अगर आपने जानकारी दे दी है या भुगतान कर दिया है, तो तुरंत साइबर क्राइम हेल्पलाइन 1930"),
])
def test_final_1930_step_is_translated(client, code, text):
    client.set_cookie("lang", code)
    html = client.post("/check/", data={"message": "ನಿಮ್ಮ KYC ಅವಧಿ ಮುಗಿದಿದೆ. ತಕ್ಷಣ OTP ಹೇಳಿ."}).get_data(as_text=True)
    assert text in html and "If you already shared details or paid" not in html


def test_call_fixed_steps_are_translated(client):
    client.set_cookie("lang", "kn")
    html = client.post("/call/", data={"transcript": "ಹಲೋ, ನಾಳೆ ಭೇಟಿಯಾಗೋಣ."}).get_data(as_text=True)
    assert "ನೀವು ಈಗಾಗಲೇ ಸೇವ್ ಮಾಡಿರುವ ನಂಬರ್‌ಗೆ ಮರಳಿ ಕರೆ ಮಾಡಿ" in html
    assert "If someone claimed to be family" not in html


def test_score_explanation_is_translated(client):
    client.set_cookie("lang", "kn")
    html = client.post("/check/", data={"message": "Dear customer your KYC expired, share OTP now. Click http://sbi-kyc.xyz/login"}
                       ).get_data(as_text=True)
    assert "ಬೇರೆ ಬೇರೆ ರೀತಿಯ ಎಚ್ಚರಿಕೆ ಸಂಕೇತಗಳು ಒಟ್ಟಿಗೆ ಕಾಣಿಸುತ್ತವೆ" in html
    assert "different kinds of warning signs" not in html
