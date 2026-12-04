"""Scam pattern monitoring with Pandas.

Counts repeated indicators (URLs, domains, phone numbers, UPI IDs), watch-list
keywords and payment instructions across community reports. Indicators seen
in at least ``RECURRING_THRESHOLD`` reports are saved to ``scam_patterns``.

Public views use *reviewed* reports only; pending reports are counted only
for the admin view.
"""
from __future__ import annotations

import re
from datetime import date, datetime

import pandas as pd

from ..db import db, utcnow
from ..models import CommunityReport, ScamPattern
from .sanitizer import defang_host, salted_hash

REPORT_COLUMNS = ["id", "category", "description", "indicator_type", "indicator_hash",
                  "indicator_masked", "indicator_domain", "status", "incident_date", "created_at"]


def reports_dataframe(statuses: tuple[str, ...]) -> pd.DataFrame:
    """Load reports with the given statuses into a DataFrame."""
    rows = CommunityReport.query.filter(CommunityReport.status.in_(statuses)).all()
    df = pd.DataFrame([{
        "id": r.id, "category": r.category, "description": r.description_sanitized or "",
        "indicator_type": r.indicator_type, "indicator_hash": r.indicator_hash,
        "indicator_masked": r.indicator_masked, "indicator_domain": r.indicator_domain,
        "status": r.status, "incident_date": r.incident_date, "created_at": r.created_at,
    } for r in rows], columns=REPORT_COLUMNS)
    if not df.empty:
        df["created_at"] = pd.to_datetime(df["created_at"])
        df["incident_date"] = pd.to_datetime(df["incident_date"]).fillna(df["created_at"])
    return df


def _occurrences(df: pd.DataFrame, config: dict, salt: str) -> pd.DataFrame:
    """Long table: one row per (report, indicator) occurrence."""
    if df.empty:
        return pd.DataFrame(columns=["report_id", "key", "masked", "type", "created_at"])
    parts = []

    ind = df[df["indicator_hash"].notna() & (df["indicator_type"] != "none")]
    parts.append(pd.DataFrame({
        "report_id": ind["id"], "key": ind["indicator_hash"], "masked": ind["indicator_masked"],
        "type": ind["indicator_type"], "created_at": ind["created_at"],
    }))

    dom = df[df["indicator_domain"].notna()]
    parts.append(pd.DataFrame({
        "report_id": dom["id"],
        "key": dom["indicator_domain"].map(lambda d: salted_hash(f"domain:{d}", salt)),
        "masked": dom["indicator_domain"].map(defang_host), "type": "domain",
        "created_at": dom["created_at"],
    }))

    text = df["description"].str.lower()
    for kw in config["PATTERN_KEYWORDS"]:
        mask = text.str.contains(rf"\b{re.escape(kw)}\b", regex=True, na=False)
        hits = df[mask]
        if not hits.empty:
            parts.append(pd.DataFrame({
                "report_id": hits["id"], "key": salted_hash(f"keyword:{kw}", salt),
                "masked": kw, "type": "keyword", "created_at": hits["created_at"],
            }))
    for label, pattern in config["PAYMENT_INSTRUCTION_PATTERNS"].items():
        non_capturing = re.sub(r"\((?!\?)", "(?:", pattern)  # avoid pandas group warning
        mask = text.str.contains(non_capturing, regex=True, na=False)
        hits = df[mask]
        if not hits.empty:
            parts.append(pd.DataFrame({
                "report_id": hits["id"], "key": salted_hash(f"payment:{label}", salt),
                "masked": label, "type": "payment instruction", "created_at": hits["created_at"],
            }))
    parts = [p for p in parts if not p.empty]
    if not parts:
        return pd.DataFrame(columns=["report_id", "key", "masked", "type", "created_at"])
    return pd.concat(parts, ignore_index=True).drop_duplicates(["report_id", "key"])


def recurring_indicators(df: pd.DataFrame, config: dict, salt: str) -> pd.DataFrame:
    """Aggregate occurrences and keep those at or above the recurring threshold."""
    occ = _occurrences(df, config, salt)
    if occ.empty:
        return pd.DataFrame(columns=["key", "masked", "type", "count", "first_seen", "last_seen", "report_ids"])
    grouped = occ.groupby(["key", "masked", "type"], as_index=False).agg(
        count=("report_id", "nunique"),
        first_seen=("created_at", "min"),
        last_seen=("created_at", "max"),
        report_ids=("report_id", lambda s: sorted(set(s))),
    )
    grouped = grouped[grouped["count"] >= config["RECURRING_THRESHOLD"]]
    return grouped.sort_values(["count", "last_seen"], ascending=[False, False]).reset_index(drop=True)


def refresh_patterns(config) -> int:
    """Recompute recurring indicators over reviewed + pending reports and upsert
    them into ``scam_patterns`` (keeping existing review statuses). Returns
    the number of recurring patterns."""
    salt = config["HASH_SALT"]
    all_df = reports_dataframe(("Reviewed", "Pending Review"))
    reviewed_df = all_df[all_df["status"] == "Reviewed"] if not all_df.empty else all_df
    recurring = recurring_indicators(all_df, config, salt)
    reviewed_counts = {}
    if not reviewed_df.empty:
        occ = _occurrences(reviewed_df, config, salt)
        reviewed_counts = occ.groupby("key")["report_id"].nunique().to_dict() if not occ.empty else {}

    existing = {p.indicator_hash: p for p in ScamPattern.query.all()}
    seen = set()
    for row in recurring.itertuples(index=False):
        pattern = existing.get(row.key)
        if pattern is None:
            pattern = ScamPattern(indicator_hash=row.key, review_status="New")
            db.session.add(pattern)
        pattern.indicator_masked = row.masked
        pattern.indicator_type = row.type
        pattern.occurrence_count = int(row.count)
        pattern.reviewed_count = int(reviewed_counts.get(row.key, 0))
        pattern.first_seen = row.first_seen.to_pydatetime()
        pattern.last_seen = row.last_seen.to_pydatetime()
        pattern.reports = CommunityReport.query.filter(CommunityReport.id.in_([int(i) for i in row.report_ids])).all()
        seen.add(row.key)
    # Patterns that dropped below the threshold stay for history but count 0.
    for key, pattern in existing.items():
        if key not in seen:
            pattern.occurrence_count = 0
            pattern.reviewed_count = 0
    db.session.commit()
    return len(seen)


# ---------------------------------------------------------------- insights

def insights_data(config) -> dict:
    """Chart + table data for the public Insights page (reviewed reports only)."""
    df = reports_dataframe(("Reviewed",))
    if df.empty:
        return {"total": 0, "categories": {"labels": [], "counts": []},
                "monthly": {"labels": [], "counts": []}, "weekly": {"labels": [], "counts": []},
                "channels": {"labels": [], "counts": []}, "recurring": []}

    cats = df["category"].value_counts()
    channels = (CommunityReport.query.with_entities(CommunityReport.source_channel)
                .filter(CommunityReport.status == "Reviewed").all())
    ch = pd.Series([c[0] for c in channels]).value_counts()

    by_month = df.set_index("incident_date").resample("MS").size()
    by_week = df.set_index("incident_date").resample("W-MON", label="left", closed="left").size()

    dismissed = {p.indicator_hash for p in ScamPattern.query.filter_by(review_status="Dismissed").all()}
    status_by_hash = {p.indicator_hash: p.review_status for p in ScamPattern.query.all()}
    rec = recurring_indicators(df, config, config["HASH_SALT"])
    recurring = [{
        "indicator": r.masked, "type": r.type, "count": int(r.count),
        "first_seen": r.first_seen.date().isoformat(), "last_seen": r.last_seen.date().isoformat(),
        "status": status_by_hash.get(r.key, "New"),
    } for r in rec.itertuples(index=False) if r.key not in dismissed]

    return {
        "total": int(len(df)),
        "categories": {"labels": cats.index.tolist(), "counts": [int(v) for v in cats.values]},
        "monthly": {"labels": [d.strftime("%b %Y") for d in by_month.index], "counts": [int(v) for v in by_month.values]},
        "weekly": {"labels": [d.strftime("%d %b") for d in by_week.index], "counts": [int(v) for v in by_week.values]},
        "channels": {"labels": ch.index.tolist(), "counts": [int(v) for v in ch.values]},
        "recurring": recurring,
    }


def top_category_this_month(today: date | None = None) -> str | None:
    today = today or utcnow().date()
    start = datetime(today.year, today.month, 1)
    row = (db.session.query(CommunityReport.category, db.func.count(CommunityReport.id).label("n"))
           .filter(CommunityReport.status == "Reviewed", CommunityReport.created_at >= start)
           .group_by(CommunityReport.category).order_by(db.text("n DESC")).first())
    return row[0] if row else None
