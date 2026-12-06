"""SQLAlchemy models for TrustCheck.

Privacy rule of thumb: nothing in these tables may hold an OTP, PIN, CVV,
password or full card/account number. Indicators are stored masked for
display plus a salted SHA-256 hash for duplicate matching.
"""
from __future__ import annotations

import json

from .db import db, utcnow

REPORT_STATUSES = ("Pending Review", "Reviewed", "Rejected")
PATTERN_STATUSES = ("New", "Under Review", "Confirmed", "Dismissed")
REPORT_CATEGORIES = (
    "UPI scam", "Phishing", "Fake job", "Loan scam", "Impersonation",
    "Fake customer support", "Lottery/prize", "Investment scam", "Other",
)
SOURCE_CHANNELS = ("SMS", "WhatsApp", "Call", "Email", "Social media")
INDICATOR_TYPES = ("url", "phone", "upi", "email", "other", "none")


class User(db.Model):
    """Optional user accounts (disabled unless ENABLE_ACCOUNTS=True)."""

    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)


class ScamIndicator(db.Model):
    __tablename__ = "scam_indicators"
    id = db.Column(db.Integer, primary_key=True)
    pattern = db.Column(db.String(300), nullable=False)
    pattern_type = db.Column(db.String(20), nullable=False, default="keyword")  # keyword|regex|url_rule
    category = db.Column(db.String(60), nullable=False, index=True)
    explanation = db.Column(db.Text, nullable=False)
    risk_weight = db.Column(db.Integer, nullable=False)
    recommended_action = db.Column(db.Text, nullable=False)
    active = db.Column(db.Boolean, nullable=False, default=True, index=True)

    __table_args__ = (
        db.CheckConstraint("risk_weight BETWEEN 0 AND 100", name="ck_indicator_weight"),
        db.CheckConstraint("pattern_type IN ('keyword','regex','url_rule')", name="ck_indicator_type"),
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id, "pattern": self.pattern, "pattern_type": self.pattern_type,
            "category": self.category, "explanation": self.explanation,
            "risk_weight": self.risk_weight, "recommended_action": self.recommended_action,
        }


class ScanHistory(db.Model):
    """Minimal, auto-expiring record of checks (hash + redacted preview only)."""

    __tablename__ = "scan_history"
    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)
    input_type = db.Column(db.String(20), nullable=False)  # message|url|both|call
    input_hash = db.Column(db.String(64), nullable=False, index=True)
    redacted_preview = db.Column(db.String(120))
    risk_level = db.Column(db.String(10), nullable=False)
    risk_score = db.Column(db.Integer, nullable=False)
    triggered_signals_json = db.Column(db.Text, nullable=False, default="[]")


class AppCounter(db.Model):
    """Simple named counters (e.g. total checks run) that outlive scan expiry."""

    __tablename__ = "app_counters"
    key = db.Column(db.String(50), primary_key=True)
    value = db.Column(db.Integer, nullable=False, default=0)

    @classmethod
    def increment(cls, key: str, by: int = 1) -> None:
        row = db.session.get(cls, key)
        if row is None:
            row = cls(key=key, value=0)
            db.session.add(row)
        row.value += by

    @classmethod
    def get(cls, key: str) -> int:
        row = db.session.get(cls, key)
        return row.value if row else 0


# Many-to-many link between recurring patterns and the reports they came from.
pattern_reports = db.Table(
    "pattern_reports",
    db.Column("pattern_id", db.Integer, db.ForeignKey("scam_patterns.id", ondelete="CASCADE"), primary_key=True),
    db.Column("report_id", db.Integer, db.ForeignKey("community_reports.id", ondelete="CASCADE"), primary_key=True),
)


class CommunityReport(db.Model):
    __tablename__ = "community_reports"
    id = db.Column(db.Integer, primary_key=True)
    report_code = db.Column(db.String(12), unique=True, index=True)
    category = db.Column(db.String(40), nullable=False, index=True)
    description_sanitized = db.Column(db.String(1200), nullable=False)
    indicator_type = db.Column(db.String(10), nullable=False, default="none", index=True)
    indicator_masked = db.Column(db.String(400))
    indicator_hash = db.Column(db.String(64), index=True)
    indicator_domain = db.Column(db.String(255), index=True)  # URL reports only
    source_channel = db.Column(db.String(20), nullable=False)
    incident_date = db.Column(db.Date, index=True)
    status = db.Column(db.String(20), nullable=False, default="Pending Review", index=True)
    reject_reason = db.Column(db.String(300))
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False, index=True)
    reviewed_at = db.Column(db.DateTime)

    __table_args__ = (
        db.CheckConstraint(
            "status IN ('Pending Review','Reviewed','Rejected')", name="ck_report_status"
        ),
        db.Index("ix_reports_status_category", "status", "category"),
    )

    @staticmethod
    def code_for(report_id: int) -> str:
        return f"R{report_id:03d}"


class ScamPattern(db.Model):
    __tablename__ = "scam_patterns"
    id = db.Column(db.Integer, primary_key=True)
    indicator_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    indicator_masked = db.Column(db.String(400), nullable=False)
    indicator_type = db.Column(db.String(30), nullable=False, index=True)
    occurrence_count = db.Column(db.Integer, nullable=False, default=0)
    reviewed_count = db.Column(db.Integer, nullable=False, default=0)
    first_seen = db.Column(db.DateTime)
    last_seen = db.Column(db.DateTime)
    review_status = db.Column(db.String(20), nullable=False, default="New", index=True)

    reports = db.relationship(
        "CommunityReport", secondary=pattern_reports, lazy="selectin",
        backref=db.backref("patterns", lazy="selectin"),
    )

    __table_args__ = (
        db.CheckConstraint(
            "review_status IN ('New','Under Review','Confirmed','Dismissed')",
            name="ck_pattern_status",
        ),
    )


class LoanAssessment(db.Model):
    """Anonymous loan-check summary, saved only when the user opts in."""

    __tablename__ = "loan_assessments"
    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    summary_json = db.Column(db.Text, nullable=False)


class AwarenessResource(db.Model):
    __tablename__ = "awareness_resources"
    id = db.Column(db.Integer, primary_key=True)
    type = db.Column(db.String(20), nullable=False, index=True)  # article|checklist|official_link
    title = db.Column(db.String(200), nullable=False)
    slug = db.Column(db.String(120), unique=True, nullable=False, index=True)
    body = db.Column(db.Text, nullable=False, default="")
    url = db.Column(db.String(500))
    category = db.Column(db.String(60))
    last_verified = db.Column(db.Date)

    __table_args__ = (
        db.CheckConstraint("type IN ('article','checklist','official_link')", name="ck_resource_type"),
    )

    @property
    def content(self) -> dict:
        """Structured body (JSON) or a plain-text fallback."""
        try:
            data = json.loads(self.body or "{}")
            return data if isinstance(data, dict) else {"paragraphs": data}
        except (TypeError, ValueError):
            return {"paragraphs": [self.body]}
