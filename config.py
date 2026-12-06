"""Application configuration for TrustCheck.

All tunable numbers (risk thresholds, limits, rule lists) live here so that
service code contains no magic numbers. Secrets are read from environment
variables (see `.env.example`).
"""
from __future__ import annotations

import os

from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    """Base configuration shared by every environment."""

    # --- Core / secrets -------------------------------------------------
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-insecure-secret-change-me")
    # Salt used for SHA-256 hashing of indicators and scan inputs.
    HASH_SALT = os.environ.get("HASH_SALT", "dev-insecure-salt-change-me")
    # Admin login password (plain in env, hashed in memory at startup).
    ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
    ENABLE_ACCOUNTS = _env_bool("ENABLE_ACCOUNTS", False)
    # Language switcher (English / Kannada / Hindi). False = English only.
    ENABLE_LANGUAGES = _env_bool("ENABLE_LANGUAGES", True)

    # --- Database ---------------------------------------------------------
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:///" + os.path.join(BASE_DIR, "instance", "trustcheck.db")
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SEED_DIR = os.path.join(BASE_DIR, "seed")
    AUTO_SEED = True

    # --- Sessions & cookies -----------------------------------------------
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    PERMANENT_SESSION_LIFETIME = 60 * 60  # admin session: 1 hour (seconds)
    WTF_CSRF_TIME_LIMIT = 60 * 60

    # --- Rate limiting (Flask-Limiter) --------------------------------------
    RATELIMIT_ENABLED = True
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED = True
    RATELIMIT_CHECK = "30 per minute"
    RATELIMIT_REPORT = "10 per hour"
    RATELIMIT_LOGIN = "10 per 15 minutes"

    # --- Input limits --------------------------------------------------------
    MAX_CONTENT_LENGTH = 64 * 1024  # bytes per request
    MAX_MESSAGE_LENGTH = 5000
    MAX_URL_LENGTH = 2048
    MAX_REPORT_DESCRIPTION = 1000
    MAX_INDICATOR_LENGTH = 300
    MAX_NAME_LENGTH = 120
    MAX_URLS_PER_CHECK = 5

    # --- Scam checker scoring ------------------------------------------------
    MAX_RISK_SCORE = 100
    RISK_THRESHOLD_MEDIUM = 30  # Low: 0-29
    RISK_THRESHOLD_HIGH = 60  # Medium: 30-59, High: 60-100
    # Max points a single signal category may contribute (stops one noisy
    # category, e.g. many urgency words, dominating the score).
    CATEGORY_WEIGHT_CAP = 60
    # Characters before a match that are searched for negations such as
    # "never share your OTP" (safety advice, not a request).
    NEGATION_WINDOW = 45
    # Categories that force at least Medium (High when combined with others).
    # A signal in one of these categories with weight >= CRITICAL_MIN_WEIGHT
    # (e.g. an OTP/PIN request or a reviewed-report URL match) is "critical".
    FORCE_MEDIUM_CATEGORIES = ["Credential request", "UPI trick", "Remote access", "Reported link"]
    CRITICAL_MIN_WEIGHT = 25
    # Bonus when several *different* kinds of warning signs appear together.
    COMBINATION_MIN_CATEGORIES = 3
    COMBINATION_BONUS = 10
    PREVIEW_LENGTH = 60

    # --- Call checker ----------------------------------------------------------
    # Audio uploads are transcribed on this server (optional `faster-whisper`)
    # and deleted immediately. Only the call-check route accepts large bodies.
    CALL_AUDIO_MAX_BYTES = 20 * 1024 * 1024
    CALL_AUDIO_MAX_SECONDS = 10 * 60
    CALL_AUDIO_EXTENSIONS = ["mp3", "m4a", "wav", "ogg", "oga", "opus", "aac", "amr", "3gp", "mp4", "webm", "flac"]
    # tiny | base | small | medium – bigger is more accurate on Indian accents but slower.
    # "medium" (~1.5 GB, downloaded on first use) is the smallest model that handles Kannada well;
    # "small" is faster and fine for English/Hindi.
    CALL_WHISPER_MODEL = os.environ.get("WHISPER_MODEL", "medium")

    # --- URL analysis (static only, never fetched) ----------------------------
    URL_MAX_LENGTH_OK = 75
    URL_MAX_SUBDOMAINS = 3
    URL_TYPOSQUAT_RATIO = 0.85
    SUSPICIOUS_TLDS = [
        "xyz", "top", "click", "info", "online", "site", "live", "icu", "buzz",
        "work", "loan", "win", "bid", "monster", "rest", "cyou", "cfd", "sbs",
        "shop", "store", "vip", "club", "fit", "tk", "ml", "ga", "cf", "gq", "pw",
    ]
    URL_SHORTENERS = [
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
        "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "s.id",
        "t.ly", "v.gd", "bitly.com", "short.io", "shorte.st", "adf.ly", "lnkd.in",
    ]
    URL_PATH_KEYWORDS = [
        "login", "signin", "verify", "verification", "kyc", "update", "claim",
        "reward", "secure", "account", "unlock", "unblock", "refund", "otp",
        "wallet", "bonus", "prize", "pan", "aadhaar", "ekyc",
    ]
    # Brand token -> known official registrable domains. Used ONLY to detect
    # brand names inside non-brand domains / lookalikes, never shown as links.
    # TODO: periodically verify this list against each organisation's website.
    KNOWN_BRANDS = {
        "netflix": ["netflix.com"],
        "fedex": ["fedex.com"],
        "fastag": ["npci.org.in"],
        "sbi": ["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbi.bank.in"],
        "hdfc": ["hdfcbank.com", "hdfc.com", "hdfcbank.bank.in"],
        "icici": ["icicibank.com", "icici.bank.in"],
        "axis": ["axisbank.com", "axis.bank.in"],
        "kotak": ["kotak.com", "kotak.bank.in"],
        "pnb": ["pnbindia.in", "pnb.bank.in"],
        "paytm": ["paytm.com", "paytmbank.com"],
        "phonepe": ["phonepe.com"],
        "gpay": ["google.com"],
        "amazon": ["amazon.in", "amazon.com"],
        "flipkart": ["flipkart.com"],
        "incometax": ["incometax.gov.in"],
        "uidai": ["uidai.gov.in"],
        "aadhaar": ["uidai.gov.in"],
        "rbi": ["rbi.org.in"],
        "npci": ["npci.org.in"],
        "airtel": ["airtel.in", "airtel.com"],
        "jio": ["jio.com"],
        "indiapost": ["indiapost.gov.in"],
        "irctc": ["irctc.co.in"],
        "epfo": ["epfindia.gov.in"],
    }
    # Second-level suffixes where the registrable domain has three labels.
    MULTI_PART_SUFFIXES = [
        "co.in", "gov.in", "org.in", "net.in", "ac.in", "edu.in", "nic.in",
        "res.in", "bank.in", "co.uk", "com.au",
    ]

    # --- Payment check --------------------------------------------------------
    NAME_MATCH_THRESHOLD = 0.9
    NAME_PARTIAL_THRESHOLD = 0.75
    AMOUNT_TOLERANCE = 0.01  # rupees
    # Common UPI handles (not exhaustive). Unknown handles get a soft warning.
    KNOWN_UPI_HANDLES = [
        "okaxis", "okhdfcbank", "okicici", "oksbi", "ybl", "ibl", "axl", "paytm",
        "pthdfc", "ptsbi", "ptaxis", "ptyes", "upi", "apl", "yapl", "rapl",
        "axisbank", "icici", "sbi", "hdfcbank", "kotak", "idfcbank", "indus",
        "federal", "pnb", "barodampay", "unionbankofindia", "aubank", "freecharge",
        "jupiteraxis", "fbl", "airtel", "jio", "waicici", "wahdfcbank", "waaxis",
        "wasbi", "kmbl", "yesbank", "allbank", "cnrb", "boi", "cboi", "idbi",
    ]

    # --- Loan check -------------------------------------------------------------
    LOAN_APR_THRESHOLD = 36.0  # % per year, "high compared to typical regulated lending"
    LOAN_UPFRONT_FEE_PCT = 10.0
    LOAN_SHORT_DURATION_DAYS = 30
    LOAN_SHORT_DURATION_COST_PCT = 10.0  # cost % considered high for a short loan
    LOAN_RATE_INCONSISTENCY_FACTOR = 1.5
    DAYS_PER_YEAR = 365

    # --- Community & patterns --------------------------------------------------
    REPORTS_PER_PAGE = 10
    RECURRING_THRESHOLD = 3
    SCAN_HISTORY_RETENTION_DAYS = 30
    PATTERN_KEYWORDS = [
        "anydesk", "teamviewer", "quicksupport", "screen share", "collect request",
        "qr code", "upi pin", "otp", "kyc", "processing fee", "registration fee",
        "telegram", "task", "lottery", "customs", "parcel", "electricity",
        "digital arrest", "refund", "cashback", "apk", "loan app", "contacts",
    ]
    PAYMENT_INSTRUCTION_PATTERNS = {
        "Pay a fee before receiving money": r"(pay|deposit|send)\w*\s+(a\s+|the\s+)?(processing|registration|security|advance|gst|file|insurance)\s+(fee|charge|deposit)",
        "Approve a collect request to receive": r"(approve|accept)\w*\s+(a\s+|the\s+)?collect\s+request",
        "Scan a QR code to receive money": r"scan\w*\s+(a\s+|the\s+)?qr",
        "Enter UPI PIN to receive": r"(enter|type)\w*\s+(my\s+|your\s+|the\s+)?(upi\s+)?pin",
        "Send money to a personal UPI ID / number": r"(pay|send|transfer)\w*\s+.{0,40}(personal\s+)?(upi\s+id|mobile\s+number|phone\s+number)",
    }


class DevelopmentConfig(Config):
    DEBUG = True


class TestingConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    WTF_CSRF_ENABLED = False
    RATELIMIT_ENABLED = False
    ADMIN_PASSWORD = "test-admin-password"


class ProductionConfig(Config):
    DEBUG = False
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", True)

    @classmethod
    def validate(cls) -> None:
        """Refuse to start in production with development secrets."""
        missing = [
            name for name in ("SECRET_KEY", "HASH_SALT", "ADMIN_PASSWORD")
            if not os.environ.get(name)
        ]
        if missing:
            raise RuntimeError(
                "Production config requires environment variables: " + ", ".join(missing)
            )


CONFIGS = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}
