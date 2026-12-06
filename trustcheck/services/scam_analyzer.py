"""Rule-based scam message analyser.

The analyser is deliberately independent of Flask and the database: it takes
a list of indicator dicts (rows of ``scam_indicators``) and a config mapping.
That keeps it unit-testable and lets a future ML model be plugged in as an
extra "signal provider" (see ``SignalProvider``) without touching the UI.
"""
from __future__ import annotations

import difflib
import re
import unicodedata
from dataclasses import asdict, dataclass, field
from typing import Callable, Iterable, Protocol

from markupsafe import Markup, escape

from .url_analyzer import UrlAnalysis, UrlAnalyzer

LOW, MEDIUM, HIGH = "Low", "Medium", "High"

# Order = priority when building "What to do next".
CATEGORY_PRIORITY = [
    "Digital arrest", "Family emergency", "Secrecy demand", "Credential request", "UPI trick", "Remote access", "Reported link",
    "Suspicious link", "KYC threat", "Personal payment", "Impersonation",
    "Advance fee", "Money demand", "Loan scam", "Fake job", "Investment bait", "Reward bait", "Link prompt",
    "Caller ID", "Urgency",
]

CATEGORY_ACTIONS = {
    "Digital arrest": "Hang up. There is no 'digital arrest' in Indian law – police, CBI, ED, customs and RBI never question you on a video call or ask you to move money to a 'safe account'.",
    "Family emergency": "Hang up and call your family member back on the number you already have saved, or call someone who is with them. Agree a family code word for emergencies.",
    "Secrecy demand": "Anyone telling you to keep a call secret is trying to stop you from getting help. Tell a family member or friend you trust right now.",
    "Money demand": "Do not send money because of a phone call, however urgent or frightening it sounds. Verify the story yourself first.",
    "Caller ID": "Caller ID names, WhatsApp photos and even voices can be faked. Don't trust a call because of who it appears to be from.",
    "Credential request": "Never share an OTP, UPI PIN, CVV or password with anyone – not even someone claiming to be from your bank.",
    "UPI trick": "Remember: you never need to enter your UPI PIN or scan a QR code to RECEIVE money. Decline the request.",
    "Remote access": "Do not install AnyDesk, TeamViewer, QuickSupport or any .apk file at a stranger's request. Uninstall it if you already did.",
    "Reported link": "Do not open this link. It matches links reviewed by our moderators after community reports.",
    "Suspicious link": "Do not open the link. Type the organisation's official website address yourself or use its official app.",
    "KYC threat": "Banks do not block accounts over a message link. Update KYC only through your bank's official app, website or branch.",
    "Personal payment": "Official fines, fees and bills are not paid to a personal UPI ID or mobile number. Verify on the official website.",
    "Impersonation": "Contact the organisation yourself using the number on your card or its official website – not the number in the message.",
    "Advance fee": "Do not pay any 'processing', 'registration' or 'release' fee to receive money, a prize, a parcel or a job.",
    "Loan scam": "Never pay a fee before a loan is disbursed. Check that the lender is a bank/NBFC registered with the RBI.",
    "Fake job": "Genuine employers do not ask you to pay to get a job or to 'unlock' earnings from tasks.",
    "Investment bait": "No genuine investment guarantees high or fixed returns. Check SEBI registration before investing.",
    "Reward bait": "You cannot win a lottery or prize you did not enter. Do not pay any 'tax' or 'fee' to claim it.",
    "Link prompt": "Avoid clicking links in unexpected messages, even if they look official.",
    "Urgency": "Pause. Scammers create panic so you act without thinking. Take time to verify independently.",
}

# Safety-centre slug suggested for each category ("I already ..." quick links).
CATEGORY_HELP = {
    "Money demand": "made-fraudulent-payment",
    "Credential request": "shared-otp-or-pin",
    "UPI trick": "made-fraudulent-payment",
    "Personal payment": "made-fraudulent-payment",
    "Advance fee": "made-fraudulent-payment",
    "Remote access": "clicked-suspicious-link",
    "Suspicious link": "clicked-suspicious-link",
    "Reported link": "clicked-suspicious-link",
}

# Score explanations, kept as (template, params) so they can be translated.
REASON_COMBINATION = "+%(bonus)s because %(n)s different kinds of warning signs appear together."
REASON_RAISED_HIGH = "Raised to High: a serious warning sign (%(cat)s) appears together with other signs."
REASON_RAISED_MEDIUM = "Raised to at least Medium because of a serious warning sign (%(cat)s)."

ACTION_IF_PAID = ("If you already shared details or paid, call the cybercrime helpline 1930 immediately "
                  "and report at cybercrime.gov.in.")
ACTION_STILL_UNSURE = ("Still unsure? Contact the organisation through its official website or the number "
                       "printed on your card.")

_NEGATION = re.compile(
    r"(do\s+not|don'?t|dont|never|nobody|no\s+one|not\s+to|kabhi\s+bhi|kabhi|mat\s+karo|mat\s+karein|"
    r"कभी\s+भी|कभी\s+नहीं|ಎಂದಿಗೂ)\W+(?:\w+\W+){0,6}$"
)
_ZERO_WIDTH = re.compile(r"[​-‏⁠﻿]")
# Hindi/Kannada spelling variants folded together: nukta dropped (ज़ -> ज),
# chandrabindu -> anusvara (हाँ -> हां), native digits -> ASCII.
_INDIC_FOLD = {0x093C: None, 0x0CBC: None, 0x0901: 0x0902,
               **{0x0966 + i: ord(str(i)) for i in range(10)},
               **{0x0CE6 + i: ord(str(i)) for i in range(10)}}
# Negation that follows or sits inside the phrase in Hindi/Kannada
# ("OTP किसी को न बताएं", "OTP ಹಂಚಿಕೊಳ್ಳಬೇಡಿ") – advice, not a request.
_INDIC_NEGATION = re.compile(r"(?<!\S)(?:मत|न|ना|नहीं)(?!\S)|ಬೇಡ|ಬಾರದು|ಕೂಡದು")
_OTHERWISE = re.compile(r"नहीं\s+तो")  # "otherwise" – part of a threat, not a negation
_NEXT_WORD = re.compile(r"[^\s.,!?।|]*\s*[^\s.,!?।|]*")
_SPACED_LETTERS = re.compile(r"\b(?:[a-z][.\-*_]){2,}[a-z]\b")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


@dataclass
class Signal:
    """One triggered rule, ready for display."""

    category: str
    weight: int
    explanation: str
    action: str
    snippet: str
    source: str = "message"  # message|url|context (a checkbox the user ticked)
    indicator_id: int | None = None

    def to_public_dict(self) -> dict:
        """Minimal form stored in scan history (no snippet = no user text)."""
        return {"category": self.category, "weight": self.weight, "source": self.source,
                "indicator_id": self.indicator_id}


@dataclass
class AnalysisResult:
    score: int
    level: str
    signals: list[Signal]
    url_results: list[UrlAnalysis]
    actions: list[str]
    help_links: list[str]
    highlighted_html: Markup
    categories: list[str] = field(default_factory=list)
    adjusted_reason: str | None = None
    # Same reasons as (English template, params) pairs, for translation.
    reason_parts: list[tuple[str, dict]] = field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return not self.signals


class SignalProvider(Protocol):
    """Extension point: a future ML classifier can implement this protocol."""

    def signals(self, normalized_text: str) -> list[Signal]: ...


_DEFAULT_UPI_HANDLES = frozenset({"ybl", "ibl", "axl", "paytm", "upi", "apl", "okaxis", "oksbi",
                                  "okicici", "okhdfcbank"})


def indic_fold(text: str) -> str:
    """NFKC, drop invisible characters and fold Hindi/Kannada spelling variants."""
    return _ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text or "")).translate(_INDIC_FOLD)


def normalize_text(text: str, upi_handles: Iterable[str] = _DEFAULT_UPI_HANDLES) -> str:
    """Lower-case, strip invisible characters and undo common obfuscation.

    Handles "K.Y.C" -> "kyc", "0TP" -> "otp", full-width/stylised characters
    (NFKC) and repeated whitespace.
    """
    text = indic_fold(text)
    text = text.lower()
    handles = set(upi_handles)
    text = _SPACED_LETTERS.sub(lambda m: re.sub(r"[.\-*_]", "", m.group(0)), text)

    def deleet(token: str) -> str:
        core = token.strip(".,!?:;()[]\"'")
        letters = sum(ch.isalpha() for ch in core)
        swaps = sum(ch in "013457@$" for ch in core)
        # Only tokens that are mostly letters with a few swapped characters
        # ("0tp", "acc0unt", "p@ytm"), so amounts ("rs500"), dates, phone
        # numbers, UPI IDs and URLs are left alone.
        is_obfuscated = (
            letters >= 2 and 0 < swaps <= letters
            and not re.search(r"\d{2,}", core)
            and "/" not in core and "." not in core
            and not ("@" in core[1:] and core.rsplit("@", 1)[1] in handles)  # a real UPI ID
        )
        return token.replace(core, core.translate(_LEET)) if is_obfuscated else token

    text = " ".join(deleet(tok) for tok in text.split())
    return re.sub(r"\s+", " ", text).strip()


class ScamAnalyzer:
    def __init__(self, indicators: Iterable[dict], config: dict,
                 extra_providers: Iterable[SignalProvider] = ()):
        self.cfg = config
        self.rules: list[tuple[re.Pattern, dict]] = []
        url_rules = []
        for ind in indicators:
            if not ind.get("active", True):
                continue
            ptype = ind.get("pattern_type", "keyword")
            if ptype == "url_rule":
                url_rules.append(ind)
                continue
            try:
                self.rules.append((self._compile(ind["pattern"], ptype), ind))
            except re.error:
                continue  # an invalid admin-entered regex must not break checks
        self.rules.sort(key=lambda r: -int(r[1]["risk_weight"]))
        self.url_analyzer = UrlAnalyzer(config, url_rules)
        self.providers = list(extra_providers)
        self.upi_handles = set(config.get("KNOWN_UPI_HANDLES", _DEFAULT_UPI_HANDLES))

    @staticmethod
    def _compile(pattern: str, ptype: str) -> re.Pattern:
        if ptype == "regex":
            return re.compile(pattern, re.I)
        words = [re.escape(w) for w in pattern.lower().split()]
        return re.compile(r"(?<![a-z0-9])" + r"\s+".join(words) + r"(?![a-z0-9])")

    # ------------------------------------------------------------------ text
    def _message_signals(self, normalized: str) -> list[Signal]:
        taken: dict[str, list[tuple[int, int]]] = {}
        signals: list[Signal] = []
        window = self.cfg["NEGATION_WINDOW"]
        # Same length as ``normalized`` so match offsets still line up.
        neg_text = _OTHERWISE.sub(lambda o: "_" * len(o.group(0)), normalized)
        for regex, ind in self.rules:
            for m in regex.finditer(normalized):
                start, end = m.span()
                cat_spans = taken.setdefault(ind["category"], [])
                if any((s <= start and end <= e) or (start <= s and e <= end) for s, e in cat_spans):
                    continue  # nested in/around a stronger match of the same category
                before = normalized[max(0, start - window):start]
                if _NEGATION.search(before):
                    continue  # e.g. "never share your OTP" is advice, not a request
                if not ind.get("negation_ok") and _INDIC_NEGATION.search(
                        neg_text[start:_NEXT_WORD.match(neg_text, end).end()]):
                    continue  # Hindi/Kannada negation inside or right after the phrase
                cat_spans.append((start, end))
                signals.append(Signal(
                    category=ind["category"], weight=int(ind["risk_weight"]),
                    explanation=ind["explanation"], action=ind["recommended_action"],
                    snippet=m.group(0), indicator_id=ind.get("id"),
                ))
                break  # count each indicator once per message
        return signals

    # ----------------------------------------------------------------- score
    def _score(self, signals: list[Signal]) -> tuple[int, str, list[tuple[str, dict]]]:
        """Sum weights (each category capped), add a combination bonus, cap at 100.

        Critical signals (OTP/PIN requests, reviewed-report URL matches, ...)
        force at least Medium, or High when any other signal is present.
        """
        cfg = self.cfg
        per_cat: dict[str, int] = {}
        for s in signals:
            per_cat[s.category] = per_cat.get(s.category, 0) + s.weight
        score = sum(min(v, cfg["CATEGORY_WEIGHT_CAP"]) for v in per_cat.values())
        reasons: list[tuple[str, dict]] = []
        if len(per_cat) >= cfg["COMBINATION_MIN_CATEGORIES"]:
            score += cfg["COMBINATION_BONUS"]
            reasons.append((REASON_COMBINATION,
                            {"bonus": cfg["COMBINATION_BONUS"], "n": len(per_cat)}))
        score = min(score, cfg["MAX_RISK_SCORE"])

        critical = [s for s in signals if s.category in cfg["FORCE_MEDIUM_CATEGORIES"]
                    and s.weight >= cfg["CRITICAL_MIN_WEIGHT"]]
        if critical:
            others = [s for s in signals if s is not critical[0]]
            if others and score < cfg["RISK_THRESHOLD_HIGH"]:
                score = cfg["RISK_THRESHOLD_HIGH"]
                reasons.append((REASON_RAISED_HIGH,
                                {"cat": critical[0].category}))
            elif score < cfg["RISK_THRESHOLD_MEDIUM"]:
                score = cfg["RISK_THRESHOLD_MEDIUM"]
                reasons.append((REASON_RAISED_MEDIUM,
                                {"cat": critical[0].category}))
        return score, self.level_for(score), reasons

    def level_for(self, score: int) -> str:
        if score >= self.cfg["RISK_THRESHOLD_HIGH"]:
            return HIGH
        if score >= self.cfg["RISK_THRESHOLD_MEDIUM"]:
            return MEDIUM
        return LOW

    # -------------------------------------------------------------- public
    def analyze(self, message: str = "", url: str = "",
                reported_lookup: Callable[[str, str], int] | None = None) -> AnalysisResult:
        message = (message or "")[: self.cfg["MAX_MESSAGE_LENGTH"]]
        url = (url or "")[: self.cfg["MAX_URL_LENGTH"]].strip()
        normalized = normalize_text(message, self.upi_handles)

        signals = self._message_signals(normalized) if normalized else []
        for sig in signals:  # show the words as the user typed them ("KYC", not "kyc")
            sig.snippet = original_text(message, sig.snippet)
        for provider in self.providers:
            signals.extend(provider.signals(normalized))

        urls = ([url] if url else []) + UrlAnalyzer.extract_urls(message, self.cfg["MAX_URLS_PER_CHECK"])
        seen, url_results = set(), []
        for u in urls:
            key = u.lower().rstrip("/")
            if key in seen or len(url_results) >= self.cfg["MAX_URLS_PER_CHECK"]:
                continue
            seen.add(key)
            analysis = self.url_analyzer.analyze(u, reported_lookup)
            url_results.append(analysis)
            for f in analysis.findings:
                category = "Reported link" if f.rule == "reported" else f.category
                signals.append(Signal(category, f.weight, f.explanation, f.action,
                                      f"{analysis.defanged} ({f.snippet})" if f.snippet else analysis.defanged,
                                      source="url"))

        score, level, reasons = self._score(signals)
        reason = " ".join(t % {k: (v.lower() if k == "cat" else v) for k, v in p.items()} for t, p in reasons) or None
        categories = sorted({s.category for s in signals},
                            key=lambda c: CATEGORY_PRIORITY.index(c) if c in CATEGORY_PRIORITY else 99)
        return AnalysisResult(
            score=score, level=level,
            signals=sorted(signals, key=lambda s: -s.weight),
            url_results=url_results,
            actions=self._actions(categories, signals),
            help_links=[CATEGORY_HELP[c] for c in categories if c in CATEGORY_HELP],
            highlighted_html=highlight(message, [s.snippet for s in signals if s.source == "message"]),
            categories=categories, adjusted_reason=reason, reason_parts=reasons,
        )

    @staticmethod
    def _actions(categories: list[str], signals: list[Signal]) -> list[str]:
        """Prioritised, de-duplicated action list."""
        actions: list[str] = []
        for cat in categories:
            if cat in CATEGORY_ACTIONS:
                actions.append(CATEGORY_ACTIONS[cat])
        for s in sorted(signals, key=lambda s: -s.weight):
            similar = any(difflib.SequenceMatcher(None, s.action.lower(), a.lower()).ratio() >= 0.7 for a in actions)
            if not similar:
                actions.append(s.action)
        if signals:
            actions.append(ACTION_IF_PAID)
        else:
            actions.append(ACTION_STILL_UNSURE)
        return actions[:7]


def _snippet_pattern(snippet: str) -> re.Pattern | None:
    words = [re.escape(w) for w in snippet.split()]
    return re.compile(r"\s+".join(words), re.I) if words else None


def original_text(message: str, snippet: str) -> str:
    """The part of ``message`` a normalised snippet came from, or the snippet if it can't be found."""
    pattern = _snippet_pattern(snippet)
    m = pattern.search(message) if pattern else None
    return m.group(0) if m else snippet


def highlight(message: str, snippets: list[str]) -> Markup:
    """Escape the message and wrap matched snippets in <mark>.

    Snippets come from the normalised text, so matching is case-insensitive
    and tolerant of extra whitespace; obfuscated matches that cannot be
    located in the original are simply listed, not highlighted.
    """
    if not message:
        return Markup("")
    spans: list[tuple[int, int]] = []
    for snip in snippets:
        pattern = _snippet_pattern(snip)
        if pattern is None:
            continue
        for m in pattern.finditer(message):
            spans.append(m.span())
    spans.sort()
    merged: list[list[int]] = []
    for s, e in spans:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    out, pos = [], 0
    for s, e in merged:
        out.append(str(escape(message[pos:s])))
        out.append(f'<mark class="tc-mark">{escape(message[s:e])}</mark>')
        pos = e
    out.append(str(escape(message[pos:])))
    return Markup("".join(out))


def result_to_history(result: AnalysisResult) -> list[dict]:
    return [s.to_public_dict() for s in result.signals]


__all__ = ["ScamAnalyzer", "AnalysisResult", "Signal", "normalize_text", "indic_fold", "highlight",
           "result_to_history", "LOW", "MEDIUM", "HIGH", "asdict"]
