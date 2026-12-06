"""Scam call checker.

Reuses the rule engine in ``scam_analyzer`` with two additions:

* call-specific rules (``seed/call_indicators.json``) for fake family
  emergencies, digital arrest, secrecy demands and money demands; and
* "what happened on the call" checkboxes, turned into signals by
  ``CallContextProvider`` so that a short or garbled transcript still gets a
  sensible result.

Like ``scam_analyzer`` this module has no Flask or database dependency.
"""
from __future__ import annotations

import json
import os
from functools import lru_cache
from typing import Iterable

from .scam_analyzer import AnalysisResult, ScamAnalyzer, Signal

# key -> (checkbox label, category, weight, explanation)
CALL_CONTEXT: dict[str, tuple[str, str, int, str]] = {
    "claims_family": (
        "The caller said they were my family member or friend, but called from an unknown number",
        "Family emergency", 25,
        "A 'relative' calling from an unknown number is the most common start of the family-emergency scam. "
        "Voices can be cloned with AI from a few seconds of social-media video.",
    ),
    "odd_voice": (
        "The voice sounded slightly off, was crying/muffled, or they avoided my questions",
        "Family emergency", 15,
        "Crying, a 'bad line' or a muffled voice hides that it isn't the real person – or that the voice is AI-generated.",
    ),
    "official_video": (
        "It was a video call with someone in police/official uniform or an office background",
        "Digital arrest", 30,
        "Scammers dress up as police, CBI or customs officers and use fake police-station backdrops on video calls.",
    ),
    "stay_on_call": (
        "I was told not to hang up, to stay on the call, or to keep my camera on",
        "Digital arrest", 25,
        "Keeping you on the line stops you from checking the story or talking to anyone. Real officials never do this.",
    ),
    "keep_secret": (
        "I was told not to tell anyone (family, bank, police)",
        "Secrecy demand", 25,
        "Isolating you from people who could warn you is a key part of almost every phone scam.",
    ),
    "money_requested": (
        "They asked me to send money, pay a fee, or move money to another account",
        "Money demand", 20,
        "The call ends with a request for money. Genuine emergencies and genuine officials can be verified first.",
    ),
    "asked_codes": (
        "They asked for an OTP, PIN or card details, or to install an app",
        "Credential request", 30,
        "No bank, official or family member needs your OTP, PIN or a remote-access app over a call.",
    ),
    "odd_number": (
        "The number was international (e.g. +92, +84, +855, +977) or showed no caller ID",
        "Caller ID", 10,
        "Many scam calls come from overseas or spoofed numbers, even when they claim to be Indian police or family.",
    ),
}

# Signals here are serious enough to force at least Medium risk on their own.
CALL_CRITICAL_CATEGORIES = ["Digital arrest", "Family emergency", "Secrecy demand"]


class CallContextProvider:
    """Turns ticked checkboxes into signals (``SignalProvider`` protocol)."""

    def __init__(self, keys: Iterable[str]):
        self.keys = [k for k in dict.fromkeys(keys) if k in CALL_CONTEXT]

    def signals(self, _normalized_text: str) -> list[Signal]:
        from .scam_analyzer import CATEGORY_ACTIONS

        out = []
        for key in self.keys:
            label, category, weight, explanation = CALL_CONTEXT[key]
            out.append(Signal(category=category, weight=weight, explanation=explanation,
                              action=CATEGORY_ACTIONS.get(category, ""), snippet=label, source="context"))
        return out


@lru_cache(maxsize=4)
def _load_call_rules(path: str, _mtime: float) -> tuple[dict, ...]:
    with open(path, encoding="utf-8") as fh:
        return tuple(json.load(fh))


def load_call_indicators(seed_dir: str) -> list[dict]:
    path = os.path.join(seed_dir, "call_indicators.json")
    return [dict(r) for r in _load_call_rules(path, os.path.getmtime(path))]


def call_config(config: dict) -> dict:
    cfg = dict(config)
    cfg["FORCE_MEDIUM_CATEGORIES"] = list(dict.fromkeys(
        list(config["FORCE_MEDIUM_CATEGORIES"]) + CALL_CRITICAL_CATEGORIES))
    return cfg


CALL_ACTION_IF_PAID = ("If you already paid or shared details, call 1930 immediately and report at "
                       "cybercrime.gov.in. You can also report fraud calls on the Sanchar Saathi "
                       "'Chakshu' portal (sancharsaathi.gov.in).")
CALL_ACTIONS_NOTHING_FOUND = (
    "Even if nothing was flagged, never send money or share codes because of a call alone.",
    "If someone claimed to be family, call them back on the number you already have saved.",
    "If someone claimed to be an official, hang up and call the organisation's official number yourself.",
)


def analyze_call(transcript: str, context_keys: Iterable[str], indicators: Iterable[dict],
                 call_indicators: Iterable[dict], config: dict, reported_lookup=None) -> AnalysisResult:
    """Analyse what a caller said plus what the user observed during the call."""
    analyzer = ScamAnalyzer(list(indicators) + list(call_indicators), call_config(config),
                            extra_providers=[CallContextProvider(context_keys)])
    result = analyzer.analyze(transcript or "", "", reported_lookup=reported_lookup)
    if result.signals:
        result.actions = [a for a in result.actions if "1930" not in a][:6]
        result.actions.append(CALL_ACTION_IF_PAID)
    else:
        result.actions = list(CALL_ACTIONS_NOTHING_FOUND)
    return result


__all__ = ["CALL_CONTEXT", "CallContextProvider", "analyze_call", "load_call_indicators", "call_config"]
