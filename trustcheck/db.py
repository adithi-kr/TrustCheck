"""Database handle, initialisation, seeding and housekeeping."""
from __future__ import annotations

import csv
import json
import logging
import os
from datetime import date, datetime, timedelta, timezone

from flask import Flask
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
log = logging.getLogger(__name__)


def utcnow() -> datetime:
    """Naive UTC timestamp (SQLite stores datetimes without tz info)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def init_db(app: Flask) -> None:
    """Create tables, seed on first run and expire old scan history."""
    from . import models  # noqa: F401  (register models with SQLAlchemy)

    with app.app_context():
        db.create_all()
        if app.config.get("AUTO_SEED", True) and models.ScamIndicator.query.count() == 0:
            seed_database(app)
        cleanup_scan_history(app.config["SCAN_HISTORY_RETENTION_DAYS"])


def cleanup_scan_history(retention_days: int) -> int:
    """Delete scan history rows older than ``retention_days``. Returns count."""
    from .models import ScanHistory

    cutoff = utcnow() - timedelta(days=retention_days)
    deleted = ScanHistory.query.filter(ScanHistory.created_at < cutoff).delete()
    db.session.commit()
    if deleted:
        log.info("Removed %d expired scan history rows", deleted)
    return deleted


# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------

def _read_json(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def seed_indicators(seed_dir: str) -> int:
    from .models import ScamIndicator

    rows = _read_json(os.path.join(seed_dir, "scam_indicators.json"))
    for row in rows:
        db.session.add(ScamIndicator(
            pattern=row["pattern"],
            pattern_type=row.get("pattern_type", "keyword"),
            category=row["category"],
            explanation=row["explanation"],
            risk_weight=int(row["risk_weight"]),
            recommended_action=row["recommended_action"],
            active=row.get("active", True),
        ))
    return len(rows)


def seed_resources(seed_dir: str) -> int:
    from .models import AwarenessResource

    rows = _read_json(os.path.join(seed_dir, "awareness_resources.json"))
    for row in rows:
        body = row.get("body")
        db.session.add(AwarenessResource(
            type=row["type"],
            title=row["title"],
            slug=row["slug"],
            body=json.dumps(body) if isinstance(body, (dict, list)) else (body or ""),
            url=row.get("url") or None,
            category=row.get("category"),
            last_verified=_parse_date(row.get("last_verified")),
        ))
    return len(rows)


def seed_reports(seed_dir: str, salt: str) -> int:
    """Load synthetic community reports through the real sanitising pipeline."""
    from .models import CommunityReport
    from .services import sanitizer

    rows = _read_json(os.path.join(seed_dir, "community_reports.json"))
    for row in rows:
        prepared = sanitizer.prepare_report(
            description=row["description"],
            indicator=row.get("indicator", ""),
            salt=salt,
        )
        # Seeds use "days_ago" so the demo data always looks recent.
        if "days_ago" in row:
            created = utcnow().replace(microsecond=0) - timedelta(days=int(row["days_ago"]))
        else:
            created = datetime.fromisoformat(row["created_at"])
        status = row["status"]
        report = CommunityReport(
            category=row["category"],
            description_sanitized=prepared.description,
            indicator_type=prepared.indicator_type,
            indicator_masked=prepared.indicator_masked,
            indicator_hash=prepared.indicator_hash,
            indicator_domain=prepared.indicator_domain,
            source_channel=row["source_channel"],
            incident_date=_parse_date(row.get("incident_date")) or (created - timedelta(days=1)).date(),
            status=status,
            reject_reason=row.get("reject_reason"),
            created_at=created,
            reviewed_at=created + timedelta(days=1) if status != "Pending Review" else None,
        )
        db.session.add(report)
        db.session.flush()
        report.report_code = CommunityReport.code_for(report.id)
    return len(rows)


def seed_database(app: Flask, reset: bool = False) -> dict:
    """Load every seed file. With ``reset`` all tables are dropped first."""
    from .services import pattern_monitor

    if reset:
        db.drop_all()
        db.create_all()
    seed_dir = app.config["SEED_DIR"]
    counts = {
        "indicators": seed_indicators(seed_dir),
        "resources": seed_resources(seed_dir),
        "reports": seed_reports(seed_dir, app.config["HASH_SALT"]),
    }
    db.session.commit()
    counts["patterns"] = pattern_monitor.refresh_patterns(app.config)
    log.info("Seeded database: %s", counts)
    return counts


def load_sample_messages(seed_dir: str) -> list[dict]:
    """Return labelled sample messages (used by tests and the demo)."""
    with open(os.path.join(seed_dir, "sample_messages.csv"), encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _parse_date(value) -> date | None:
    if not value:
        return None
    return date.fromisoformat(value)
