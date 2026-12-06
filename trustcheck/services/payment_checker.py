"""Payment recipient check – compares who you *intend* to pay with who the
payment screen actually shows. Everything is processed in memory only.
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field

TITLES = {
    "mr", "mrs", "ms", "miss", "dr", "shri", "sri", "smt", "kumari", "km", "prof",
    "m/s", "ms.", "sir", "madam", "late", "er", "adv",
}
OFFICIAL_WORDS = re.compile(
    r"\b(bank|ltd|limited|pvt|private|llp|govt|government|department|dept|electricity|board|"
    r"corporation|municipal|police|court|insurance|hospital|school|college|university|traders|"
    r"enterprises|store|stores|services|solutions|society|trust|foundation|office|authority)\b",
    re.I,
)
# (lookalike sequence, canonical form) – applied to both sides before comparing.
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("|", "l"), ("i", "l"),
              ("5", "s"), ("3", "e"), ("@", "a"), ("8", "b")]

MATCH, PARTIAL, MISMATCH = "Match", "Partial match", "Mismatch"

SELF_CONFIRMING = "Details came from the requester"
NO_TRUSTED_ID = "No trusted ID to compare"
PHONE_LOOKUP_STEP = ("Find their real name: open your UPI app, choose \"Pay phone number\", enter the number saved "
                     "in YOUR contacts and note the name it shows (don't pay). Then compare it with this payment screen.")


@dataclass
class PaymentInput:
    expected_name: str
    shown_name: str
    expected_id: str = ""
    shown_id: str = ""
    expected_amount: float | None = None
    shown_amount: float | None = None
    source: str = "qr"  # qr|collect|message|call|other
    intent: str = "pay"  # pay|receive
    purpose: str = "personal"  # personal|business|official
    pressured: bool = False
    # Where the "intended" name/ID came from: contacts|in_person|phone_lookup|same_channel|unknown
    details_source: str = "contacts"


@dataclass
class Finding:
    severity: str  # high|medium|low|info
    title: str
    detail: str  # English template; %(name)s values come from ``params``
    params: dict = field(default_factory=dict)

    @property
    def text(self) -> str:
        return self.detail % self.params if self.params else self.detail


@dataclass
class PaymentResult:
    verdict: str
    risk_level: str
    name_similarity: int
    findings: list[Finding] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)


# --------------------------------------------------------------------- names

def deglyph(text: str) -> str:
    out = text.lower()
    for src, dst in HOMOGLYPHS:
        out = out.replace(src, dst)
    return out


def name_tokens(name: str) -> list[str]:
    cleaned = re.sub(r"[^a-z0-9\s/]", " ", (name or "").lower())
    return [t for t in cleaned.split() if t and t not in TITLES]


def _token_similarity(a: str, b: str) -> float:
    if a == b:
        return 1.0
    if len(a) == 1 or len(b) == 1:  # initial vs full word, e.g. "R" vs "Rohit"
        return 0.95 if a[0] == b[0] else 0.0
    return difflib.SequenceMatcher(None, a, b).ratio()


def name_similarity(expected: str, shown: str) -> float:
    """0..1 similarity, tolerant of case, titles, initials and word order."""
    ta, tb = name_tokens(expected), name_tokens(shown)
    if not ta or not tb:
        return 0.0
    # Order-insensitive whole-string comparison.
    whole = difflib.SequenceMatcher(None, " ".join(sorted(ta)), " ".join(sorted(tb))).ratio()
    # Greedy best token pairing (handles "Sharma Rohit" vs "R. Sharma").
    short, long_ = (ta, tb) if len(ta) <= len(tb) else (tb, ta)
    remaining = list(long_)
    total = 0.0
    for tok in short:
        best = max(remaining, key=lambda r: _token_similarity(tok, r))
        total += _token_similarity(tok, best)
        remaining.remove(best)
    paired = total / len(short)
    # Penalise when one name has extra words the other lacks.
    coverage = len(short) / len(long_)
    paired = paired * (0.85 + 0.15 * coverage)
    return max(whole, paired)


def is_lookalike(expected: str, shown: str) -> bool:
    """True when two different strings become identical after homoglyph folding
    (e.g. "Rohit Sharma" vs "Rohlt Sharrna", "paytm" vs "paytrn")."""
    a, b = " ".join(name_tokens(expected)), " ".join(name_tokens(shown))
    return bool(a and b) and a != b and deglyph(a) == deglyph(b)


# ----------------------------------------------------------------- IDs/phones

def parse_payee_id(value: str) -> dict:
    value = (value or "").strip().lower()
    if not value:
        return {"kind": "none", "raw": ""}
    if "@" in value:
        user, handle = value.rsplit("@", 1)
        return {"kind": "upi", "raw": value, "user": user, "handle": handle}
    digits = re.sub(r"\D", "", value)
    if 10 <= len(digits) <= 13:
        return {"kind": "phone", "raw": value, "digits": digits[-10:]}
    if 9 <= len(digits) <= 18:
        return {"kind": "account", "raw": value, "digits": digits}
    return {"kind": "other", "raw": value}


def looks_personal(pid: dict) -> bool:
    """Phone numbers and phone-based / name-like UPI IDs look personal."""
    if pid["kind"] == "phone":
        return True
    if pid["kind"] == "upi":
        user = pid["user"]
        return bool(re.fullmatch(r"\+?\d{10,12}", user)) or bool(re.fullmatch(r"[a-z]+[._]?[a-z]*\d{0,4}", user)) and not OFFICIAL_WORDS.search(user.replace(".", " "))
    return False


# ---------------------------------------------------------------------- main

def check_payment(data: PaymentInput, config: dict) -> PaymentResult:
    findings: list[Finding] = []
    sim = name_similarity(data.expected_name, data.shown_name)
    sim_pct = round(sim * 100)
    lookalike = is_lookalike(data.expected_name, data.shown_name)

    # --- Name
    if lookalike:
        findings.append(Finding("high", "Look-alike name",
            "'%(shown)s' imitates '%(expected)s' using similar-looking letters "
            "(e.g. 'rn' for 'm', 'l' for 'i'). This is a common way to fake a trusted payee.",
            {"shown": data.shown_name, "expected": data.expected_name}))
    elif sim >= config["NAME_MATCH_THRESHOLD"]:
        findings.append(Finding("info", "Name matches", "The names are %(pct)s%% similar.", {"pct": sim_pct}))
    elif sim >= config["NAME_PARTIAL_THRESHOLD"]:
        findings.append(Finding("medium", "Name only partly matches",
            "The names are %(pct)s%% similar. Small differences can be nicknames or initials – or an impostor.",
            {"pct": sim_pct}))
    else:
        findings.append(Finding("high", "Name does not match",
            "The name shown ('%(shown)s') is only %(pct)s%% similar to who you meant to pay.",
            {"shown": data.shown_name, "pct": sim_pct}))

    # --- ID / handle
    exp_id, shown_id = parse_payee_id(data.expected_id), parse_payee_id(data.shown_id)
    id_mismatch = False
    if exp_id["kind"] != "none" and shown_id["kind"] != "none":
        if exp_id["kind"] == "upi" and shown_id["kind"] == "upi":
            if exp_id["raw"] != shown_id["raw"]:
                id_mismatch = True
                if deglyph(exp_id["raw"]) == deglyph(shown_id["raw"]):
                    findings.append(Finding("high", "Look-alike UPI ID",
                        "'%(shown)s' looks like '%(expected)s' but uses swapped look-alike characters.",
                        {"shown": shown_id["raw"], "expected": exp_id["raw"]}))
                elif exp_id["user"] == shown_id["user"]:
                    findings.append(Finding("high", "Different UPI handle",
                        "Same name part but a different bank handle (@%(shown)s instead of @%(expected)s).",
                        {"shown": shown_id["handle"], "expected": exp_id["handle"]}))
                else:
                    findings.append(Finding("high", "UPI ID does not match",
                        "You expected '%(expected)s' but the payment shows '%(shown)s'.",
                        {"shown": shown_id["raw"], "expected": exp_id["raw"]}))
        else:
            a = exp_id.get("digits") or exp_id["raw"]
            b = shown_id.get("digits") or shown_id["raw"]
            if exp_id["kind"] == "phone" and shown_id["kind"] == "upi":
                b = re.sub(r"\D", "", shown_id["user"])[-10:]
            if exp_id["kind"] == "upi" and shown_id["kind"] == "phone":
                a = re.sub(r"\D", "", exp_id["user"])[-10:]
            # A phone number can't be compared with a name-style UPI ID (e.g. rohit@okaxis).
            comparable = len(a) == 10 and len(b) == 10 if {exp_id["kind"], shown_id["kind"]} == {"phone", "upi"} else True
            if not comparable:
                findings.append(Finding("low", "Phone and UPI ID can't be compared",
                    "A phone number and a name-style UPI ID can't be matched directly. Look up the phone number in "
                    "your UPI app to see whose name it belongs to, and compare that name instead."))
            elif a != b:
                id_mismatch = True
                findings.append(Finding("high", "Payment ID does not match",
                    "The number/ID on the payment screen is different from the one you expected."))
    if shown_id["kind"] == "upi" and shown_id["handle"] not in config["KNOWN_UPI_HANDLES"]:
        findings.append(Finding("low", "Unfamiliar UPI handle",
            "'@%(handle)s' is not in our list of common handles. It may be genuine, but double-check.",
            {"handle": shown_id["handle"]}))
    if shown_id["kind"] == "upi" and re.search(r"(rn|vv|0|1)", shown_id["handle"]) and \
            any(deglyph(shown_id["handle"]) == deglyph(h) for h in config["KNOWN_UPI_HANDLES"] if h != shown_id["handle"]):
        findings.append(Finding("high", "Look-alike bank handle",
            "'@%(handle)s' imitates a common bank handle using look-alike characters.",
            {"handle": shown_id["handle"]}))

    # --- Where the "intended" details came from
    trusted_id = exp_id["kind"] != "none" and data.details_source != "same_channel"
    if data.details_source == "same_channel":
        findings.append(Finding("high", SELF_CONFIRMING,
            "You copied the name or ID from the same message, link or QR you are checking, so it will always match. "
            "This check only protects you when the 'intended' details come from somewhere you trust, such as "
            "your saved contacts."))
    elif not trusted_id:
        findings.append(Finding("low", NO_TRUSTED_ID,
            "Only the name was compared. For a stronger check, look up their phone number in your UPI app to see "
            "the bank-registered name, and enter that number above."))

    # --- Official/business payment to a personal-looking ID
    official_payee = data.purpose in ("business", "official") or bool(OFFICIAL_WORDS.search(data.expected_name or ""))
    if official_payee and shown_id["kind"] != "none" and looks_personal(shown_id):
        findings.append(Finding("high" if data.purpose == "official" else "medium", "Personal ID for an official payment",
            "The payment goes to what looks like a personal number/UPI ID. Government bodies, banks and companies "
            "collect payments through their official website or app."))

    # --- Collect request when you expect to receive money
    if data.intent == "receive" and data.source in ("collect", "qr"):
        findings.append(Finding("high", "You are being asked to PAY, not receive",
            "You said you expect to RECEIVE money, but a collect request / QR code is used to SEND money "
            "from your account. You never need to scan, approve or enter a PIN to receive money."))
    elif data.source == "collect":
        findings.append(Finding("medium", "Collect request",
            "Approving a collect request sends money from your account. Approve only if you started this payment."))

    # --- Amount
    if data.expected_amount is not None and data.shown_amount is not None:
        if abs(data.expected_amount - data.shown_amount) > config["AMOUNT_TOLERANCE"]:
            sev = "high" if data.shown_amount > data.expected_amount else "medium"
            findings.append(Finding(sev, "Amount is different",
                "You expected ₹%(expected)s but the request is for ₹%(shown)s.",
                {"expected": f"{data.expected_amount:,.2f}", "shown": f"{data.shown_amount:,.2f}"}))

    # --- Source / pressure
    if data.source in ("call", "message"):
        findings.append(Finding("medium" if data.pressured else "low", "Request came by call/message",
            "Payment requests that arrive by phone call or message are a common route for fraud."))
    if data.pressured:
        findings.append(Finding("medium", "You are being rushed",
            "Pressure to pay quickly is a classic scam tactic. Genuine payees can wait while you verify."))

    # --- Verdict
    highs = sum(f.severity == "high" for f in findings)
    mediums = sum(f.severity == "medium" for f in findings)
    if lookalike or id_mismatch or sim < config["NAME_PARTIAL_THRESHOLD"]:
        verdict = MISMATCH
    elif sim < config["NAME_MATCH_THRESHOLD"]:
        verdict = PARTIAL
    else:
        verdict = MATCH
    if verdict == MATCH and data.details_source == "same_channel":
        verdict = PARTIAL  # nothing independent was actually compared
    if highs:
        risk = "High"
    elif mediums or verdict == PARTIAL:
        risk = "Medium"
    else:
        risk = "Low"

    return PaymentResult(verdict, risk, sim_pct, findings, _next_steps(risk, data, findings))


def _next_steps(risk: str, data: PaymentInput, findings: list[Finding]) -> list[str]:
    titles = {f.title for f in findings}
    steps: list[str] = []
    if risk == "High":
        steps.append("Do not pay. Stop and verify the recipient first.")
        steps.append("Confirm the recipient by calling a number from their official website or one you already trust – not a number from the message or caller.")
    elif risk == "Medium":
        steps.append("Pause before paying. Confirm the recipient's name and UPI ID directly with them.")
    else:
        steps.append("Details look consistent. Still check the name your UPI app shows on the final screen before entering your PIN.")
    if SELF_CONFIRMING in titles or NO_TRUSTED_ID in titles or "Phone and UPI ID can't be compared" in titles:
        steps.append(PHONE_LOOKUP_STEP)
    if SELF_CONFIRMING in titles or data.source in ("call", "message"):
        steps.append("Call them on the number saved in your phone (not one from the message) and ask them to confirm "
                     "their UPI name and ID before you pay.")
    if "You are being asked to PAY, not receive" in titles or "Collect request" in titles:
        steps.append("Decline the collect request / do not scan the QR. You never enter a UPI PIN to receive money.")
    if "Personal ID for an official payment" in titles:
        steps.append("Pay official dues only through the organisation's official website or app.")
    if "Amount is different" in titles:
        steps.append("Do not pay a different amount than agreed. Ask for a corrected request from a verified contact.")
    steps.append("If you already paid a suspicious recipient, call 1930 immediately and report at cybercrime.gov.in, then inform your bank.")
    return steps
