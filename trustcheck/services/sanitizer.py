"""Privacy helpers: redaction of secrets/PII, masking, defanging and hashing.

Nothing here touches the network or the database. All functions are pure so
they can be unit-tested and reused by seeding, the checker and reports.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------
_SECRET_WORDS = r"(?:otp|one[\s-]?time[\s-]?password|pin|mpin|upi\s*pin|code|passcode|password|cvv|verification\s+code)"
# "OTP is 482913", "pin: 1234", "code - 5521"
OTP_AFTER_WORD = re.compile(_SECRET_WORDS + r"(?:\W{0,3}\w{0,12}){0,3}?\W{0,5}(\d{4,8})\b", re.I)
# "482913 is your OTP"
OTP_BEFORE_WORD = re.compile(r"\b(\d{4,8})\b(?=\W{0,5}(?:\w+\W{1,3}){0,3}?" + _SECRET_WORDS + r"\b)", re.I)
CVV_NUMBER = re.compile(r"(cvv|cvc)\W{0,10}(\d{3,4})\b", re.I)
# 12-19 digits, optionally grouped by spaces or hyphens.
LONG_NUMBER = re.compile(r"(?<![\w])(?:\d[ -]?){11,18}\d(?![\w])")
ACCOUNT_NEAR_WORD = re.compile(r"((?:a/c|acct|account|acc)(?:\s*(?:no|number|num)\.?)?\W{0,5})(\d{9,18})\b", re.I)
PAN = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", re.I)
EMAIL = re.compile(r"\b[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")
UPI_ID = re.compile(r"\b([\w.\-]{2,})@([A-Za-z][A-Za-z0-9]{1,24})\b(?![.@\w])")
PHONE = re.compile(r"(?<![\w])(?:\+?91[\s-]?|0)?([6-9]\d{4}[\s-]?\d{5})(?![\w])")
URL = re.compile(r"\b((?:https?://|www\.)[^\s<>\"']+|[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.[a-z]{2,24}/[^\s<>\"']*)", re.I)
HONORIFIC_NAME = re.compile(
    r"\b(Mr|Mrs|Ms|Miss|Dr|Shri|Smt|Sri|Kumari)\.?\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})"
)
NAME_INTRO = re.compile(
    r"\b(my name is|name is|named|name:|caller name|called himself|called herself|introduced (?:himself|herself) as)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})",
    re.I,
)

REDACTION_LABELS = {
    "otp": "[REDACTED-OTP]",
    "cvv": "[REDACTED-CVV]",
    "card": "[REDACTED-CARD]",
    "aadhaar": "[REDACTED-AADHAAR]",
    "account": "[REDACTED-ACCOUNT]",
    "pan": "[REDACTED-PAN]",
    "email": "[REDACTED-EMAIL]",
    "name": "[NAME]",
}


@dataclass
class RedactionResult:
    text: str
    redactions: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.redactions)


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def luhn_valid(number: str) -> bool:
    """Luhn checksum used by payment card numbers."""
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if len(digits) < 12:
        return False
    checksum = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def looks_like_aadhaar(number: str) -> bool:
    digits = re.sub(r"\D", "", number)
    return len(digits) == 12 and digits[0] not in "01"


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

def redact_text(text: str, redact_names: bool = True) -> RedactionResult:
    """Redact secrets and personal data from free text.

    Removes OTP/PIN-like codes near trigger words, CVVs, card numbers (Luhn),
    Aadhaar-like numbers, account numbers, PAN, email addresses and (where
    feasible) personal names introduced by honorifics or "my name is".
    Phone numbers and UPI IDs are *masked* (partially kept) rather than removed.
    """
    if not text:
        return RedactionResult("")
    found: list[str] = []

    def _sub(pattern: re.Pattern, label: str, s: str, group: int = 0) -> str:
        def repl(m: re.Match) -> str:
            found.append(label)
            if group:
                start, end = m.span(group)
                return m.group(0)[: start - m.start()] + REDACTION_LABELS[label] + m.group(0)[end - m.start():]
            return REDACTION_LABELS[label]
        return pattern.sub(repl, s)

    out = _sub(EMAIL, "email", text)
    out = _sub(CVV_NUMBER, "cvv", out, group=2)

    def long_number(m: re.Match) -> str:
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        if len(digits) >= 13 and luhn_valid(digits):
            found.append("card")
            return REDACTION_LABELS["card"]
        if looks_like_aadhaar(digits):
            found.append("aadhaar")
            return REDACTION_LABELS["aadhaar"]
        if luhn_valid(digits):
            found.append("card")
            return REDACTION_LABELS["card"]
        if len(digits) >= 12:
            found.append("account")
            return REDACTION_LABELS["account"]
        return raw

    out = LONG_NUMBER.sub(long_number, out)
    out = _sub(ACCOUNT_NEAR_WORD, "account", out, group=2)
    out = _sub(OTP_AFTER_WORD, "otp", out, group=1)
    out = _sub(OTP_BEFORE_WORD, "otp", out, group=1)
    out = _sub(PAN, "pan", out)
    if redact_names:
        out = _sub(HONORIFIC_NAME, "name", out, group=2)
        out = _sub(NAME_INTRO, "name", out, group=2)
    # Mask (not remove) phone numbers and UPI IDs so reports stay useful.
    out = UPI_ID.sub(lambda m: mask_upi(m.group(0)), out)
    out = PHONE.sub(lambda m: mask_phone(m.group(0)), out)
    return RedactionResult(out, found)


def sanitize_description(text: str, max_length: int = 1000) -> RedactionResult:
    """Redact, defang URLs and trim a community-report description."""
    cleaned = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", text or "").strip()
    result = redact_text(cleaned)
    defanged = URL.sub(lambda m: defang_url(m.group(0)), result.text)
    return RedactionResult(defanged[:max_length], result.redactions)


def preview(text: str, length: int = 60) -> str:
    """Short redacted preview for scan history."""
    redacted = redact_text(text or "").text
    redacted = URL.sub(lambda m: defang_url(m.group(0)), redacted)
    redacted = re.sub(r"\s+", " ", redacted).strip()
    return redacted[:length] + ("…" if len(redacted) > length else "")


# ---------------------------------------------------------------------------
# Masking & defanging
# ---------------------------------------------------------------------------

def mask_phone(phone: str) -> str:
    """98XXXXX210 style: keep first 2 and last 3 digits of the 10-digit number."""
    digits = re.sub(r"\D", "", phone or "")
    if len(digits) > 10:
        digits = digits[-10:]
    if len(digits) < 6:
        return "X" * len(digits)
    return digits[:2] + "X" * (len(digits) - 5) + digits[-3:]


def mask_upi(upi: str) -> str:
    """ro***@okaxis style: keep first 2 characters of the user part and handle."""
    if "@" not in (upi or ""):
        return mask_generic(upi)
    user, handle = upi.rsplit("@", 1)
    if re.fullmatch(r"\+?\d{10,12}", user):
        return f"{mask_phone(user)}@{handle.lower()}"
    return f"{user[:2]}***@{handle.lower()}"


def mask_email(email: str) -> str:
    user, _, domain = (email or "").partition("@")
    return f"{user[:2]}***@{defang_host(domain)}"


def mask_generic(value: str) -> str:
    value = value or ""
    if len(value) <= 4:
        return "*" * len(value)
    return value[:2] + "*" * min(len(value) - 4, 8) + value[-2:]


def defang_host(host: str) -> str:
    return (host or "").replace(".", "[.]")


def defang_url(url: str) -> str:
    """hxxp://example[.]com/path – safe to display, never clickable."""
    url = (url or "").strip()
    url = re.sub(r"^http", "hxxp", url, flags=re.I)
    scheme_split = url.split("://", 1)
    if len(scheme_split) == 2:
        scheme, rest = scheme_split
        host, sep, path = rest.partition("/")
        return f"{scheme}://{defang_host(host)}{sep}{path}"
    host, sep, path = url.partition("/")
    return f"{defang_host(host)}{sep}{path}"


def refang_url(url: str) -> str:
    return (url or "").replace("[.]", ".").replace("hxxp", "http")


# ---------------------------------------------------------------------------
# Indicator normalisation & hashing
# ---------------------------------------------------------------------------

def salted_hash(value: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{value}".encode("utf-8")).hexdigest()


def detect_indicator_type(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return "none"
    if EMAIL.fullmatch(value):
        return "email"
    if UPI_ID.fullmatch(value):
        return "upi"
    digits = re.sub(r"[\s\-+()]", "", value)
    if digits.isdigit() and 10 <= len(digits) <= 13:
        return "phone"
    if URL.fullmatch(value) or re.match(r"^(https?://|www\.)", value, re.I) or re.fullmatch(
        r"[a-z0-9-]+(\.[a-z0-9-]+)+(/\S*)?", value, re.I
    ):
        return "url"
    return "other"


def normalize_url(url: str) -> tuple[str, str]:
    """Return (normalised URL without scheme/query, lowercase host)."""
    raw = refang_url((url or "").strip())
    if not re.match(r"^[a-z][a-z0-9+.-]*://", raw, re.I):
        raw = "http://" + raw
    parts = urlsplit(raw)
    host = (parts.hostname or "").lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    path = parts.path.rstrip("/")
    return f"{host}{path}", host


def normalize_indicator(indicator_type: str, value: str) -> str:
    value = (value or "").strip()
    if indicator_type == "phone":
        return re.sub(r"\D", "", value)[-10:]
    if indicator_type in ("upi", "email"):
        return value.lower()
    if indicator_type == "url":
        return normalize_url(value)[0]
    return re.sub(r"\s+", " ", value.lower())


def mask_indicator(indicator_type: str, value: str) -> str:
    if indicator_type == "phone":
        return mask_phone(value)
    if indicator_type == "upi":
        return mask_upi(value)
    if indicator_type == "email":
        return mask_email(value)
    if indicator_type == "url":
        normalized, _host = normalize_url(value)
        scheme = "https" if value.lower().startswith("https") else "http"
        return defang_url(f"{scheme}://{normalized}")
    return mask_generic(redact_text(value).text)


@dataclass
class PreparedReport:
    description: str
    redactions: list[str]
    indicator_type: str
    indicator_masked: str | None
    indicator_hash: str | None
    indicator_domain: str | None


def prepare_report(description: str, indicator: str, salt: str, max_length: int = 1000) -> PreparedReport:
    """Sanitise a report's text and convert its indicator to masked + hashed form."""
    desc = sanitize_description(description, max_length)
    indicator = (indicator or "").strip()
    itype = detect_indicator_type(indicator)
    if itype == "none":
        return PreparedReport(desc.text, desc.redactions, "none", None, None, None)
    normalized = normalize_indicator(itype, indicator)
    domain = normalize_url(indicator)[1] if itype == "url" else None
    return PreparedReport(
        description=desc.text,
        redactions=desc.redactions,
        indicator_type=itype,
        indicator_masked=mask_indicator(itype, indicator),
        indicator_hash=salted_hash(f"{itype}:{normalized}", salt),
        indicator_domain=domain,
    )
