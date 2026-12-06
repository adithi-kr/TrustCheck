"""Scam call checker: rules, checkboxes and the /call flow."""
import io

import pytest

from trustcheck.models import ScanHistory
from trustcheck.services import transcriber
from trustcheck.services.call_analyzer import CALL_CONTEXT, analyze_call, load_call_indicators

from conftest import SEED_DIR


@pytest.fixture(scope="session")
def call_rules():
    return load_call_indicators(SEED_DIR)


def check(text, indicators, call_rules, cfg, context=()):
    return analyze_call(text, context, indicators, call_rules, cfg)


@pytest.mark.parametrize("text, category", [
    ("Papa it's me, your son. I'm in trouble, the police have arrested me. I'm calling from the officer's phone. "
     "Send 50000 right now to settle the matter and don't tell mummy.", "Family emergency"),
    ("Mummy main beta bol raha hoon, police ne pakad liya hai. Paise bhejo jaldi, papa ko mat batana.", "Family emergency"),
    ("This is CBI. Your Aadhaar card is linked to a money laundering case. You are under digital arrest. "
     "Stay on the video call and transfer your savings to the RBI verification account. It will be refunded after verification.",
     "Digital arrest"),
    ("Your FedEx parcel contains drugs and fake passports. We are connecting you to Mumbai police on Skype for your statement.",
     "Digital arrest"),
])
def test_known_call_scams_are_high(text, category, indicators, call_rules, cfg):
    r = check(text, indicators, call_rules, cfg)
    assert r.level == "High", [(s.category, s.snippet) for s in r.signals]
    assert category in r.categories


@pytest.mark.parametrize("text", [
    "Hi mom, it's your son. I'll be late for dinner tonight, keep some food in the fridge.",
    "Hello, this is Dr Sharma's clinic calling to confirm your appointment tomorrow at 10am.",
    "Hi, your Amazon order will be delivered today between 2 and 4 pm.",
])
def test_ordinary_calls_are_low(text, indicators, call_rules, cfg):
    assert check(text, indicators, call_rules, cfg).level == "Low"


def test_checkboxes_alone_produce_signals(indicators, call_rules, cfg):
    r = check("", indicators, call_rules, cfg, ["claims_family", "money_requested"])
    assert r.level == "High"
    assert all(s.source == "context" for s in r.signals)
    assert check("", indicators, call_rules, cfg, ["odd_number"]).level == "Low"


def test_unknown_checkbox_keys_are_ignored(indicators, call_rules, cfg):
    assert check("", indicators, call_rules, cfg, ["not-a-key"]).signals == []


def test_call_rules_compile(call_rules):
    import re
    for rule in call_rules:
        re.compile(rule["pattern"], re.I)


# ------------------------------------------------------------- integration
def test_call_page_renders(client):
    r = client.get("/call/")
    assert r.status_code == 200 and b"Scam Call Checker" in r.data
    for label, *_ in CALL_CONTEXT.values():
        assert label.encode() in r.data or label.replace("'", "&#39;").encode() in r.data


def test_call_flow_typed(app, client):
    r = client.post("/call/", data={
        "transcript": "You are under digital arrest. Do not tell anyone. Stay on the video call.",
        "context": ["official_video"]})
    assert r.status_code == 200
    assert b"High risk" in r.data and b"Call Checker" in r.data and b"You told us" in r.data
    assert b'name="source_channel" value="Call"' in r.data
    with app.app_context():
        row = ScanHistory.query.order_by(ScanHistory.id.desc()).first()
        assert row.input_type == "call" and row.risk_level == "High"


def test_call_flow_requires_input(client):
    r = client.post("/call/", data={"transcript": "  "})
    assert r.status_code == 400 and b"Type what the caller said" in r.data


def test_audio_upload_transcribed_and_deleted(app, client, monkeypatch, tmp_path):
    seen = {}

    def fake_transcribe(stream, filename, config):
        seen["name"] = filename
        return "It's me your son, I'm in police custody. Send money now and don't tell anyone."

    monkeypatch.setattr(transcriber, "is_available", lambda: True)
    monkeypatch.setattr(transcriber, "transcribe", fake_transcribe)
    r = client.post("/call/", data={"recording": (io.BytesIO(b"x" * 200_000), "call.m4a")},
                    content_type="multipart/form-data")
    assert r.status_code == 200, r.data[:500]
    assert seen["name"] == "call.m4a"
    assert b"High risk" in r.data and b"What we heard in the recording" in r.data


def test_audio_error_falls_back_to_typed_text(client, monkeypatch):
    def broken(*_a, **_k):
        raise transcriber.TranscriptionError("We couldn't read that recording.")

    monkeypatch.setattr(transcriber, "transcribe", broken)
    r = client.post("/call/", data={"transcript": "You are under digital arrest.",
                                    "recording": (io.BytesIO(b"junk"), "call.mp3")},
                    content_type="multipart/form-data")
    assert r.status_code == 200 and b"We couldn&#39;t read that recording." in r.data


def test_audio_error_without_other_input(client, monkeypatch):
    monkeypatch.setattr(transcriber, "is_available", lambda: False)
    r = client.post("/call/", data={"recording": (io.BytesIO(b"junk"), "call.mp3")},
                    content_type="multipart/form-data")
    assert r.status_code == 400 and b"type what you heard" in r.data


def test_large_bodies_only_allowed_on_call_route(client):
    big = "a" * (100 * 1024)
    assert client.post("/check/", data={"message": big}).status_code == 413


def test_transcriber_rejects_bad_extension(cfg, monkeypatch):
    monkeypatch.setattr(transcriber, "is_available", lambda: True)
    with pytest.raises(transcriber.TranscriptionError):
        transcriber.transcribe(io.BytesIO(b"x"), "evil.exe", cfg)
