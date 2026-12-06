"""Glue between Flask/DB and the pure services (analyzer, lookups, history)."""
from __future__ import annotations

import json

from flask import current_app

from ..db import db
from ..models import AppCounter, CommunityReport, ScamIndicator, ScanHistory
from . import sanitizer
from .scam_analyzer import AnalysisResult, ScamAnalyzer, result_to_history


def config_dict() -> dict:
    return dict(current_app.config)


def get_message_indicators() -> list[dict]:
    """Active indicators from the database plus the Hindi/Kannada message rules."""
    from .regional_rules import load_regional_indicators

    rows = [i.to_dict() for i in ScamIndicator.query.filter_by(active=True).all()]
    return rows + load_regional_indicators(current_app.config["SEED_DIR"], "message")


def get_analyzer() -> ScamAnalyzer:
    """Build an analyzer from the active indicators."""
    return ScamAnalyzer(get_message_indicators(), config_dict())


def reported_url_count(normalized_url: str, host: str) -> int:
    """Number of *reviewed* community reports matching this URL or its domain."""
    salt = current_app.config["HASH_SALT"]
    url_hash = sanitizer.salted_hash(f"url:{normalized_url}", salt)
    return CommunityReport.query.filter(
        CommunityReport.status == "Reviewed",
        CommunityReport.indicator_type == "url",
        db.or_(CommunityReport.indicator_hash == url_hash, CommunityReport.indicator_domain == host),
    ).count()


def get_call_indicators() -> list[dict]:
    from .call_analyzer import load_call_indicators

    from .regional_rules import load_regional_indicators

    seed_dir = current_app.config["SEED_DIR"]
    return load_call_indicators(seed_dir) + load_regional_indicators(seed_dir, "call")


def record_scan(message: str, url: str, result: AnalysisResult, input_type: str | None = None) -> None:
    """Store only a salted hash and a short redacted preview of the input."""
    input_type = input_type or ("both" if message and url else ("url" if url else "message"))
    salt = current_app.config["HASH_SALT"]
    db.session.add(ScanHistory(
        input_type=input_type,
        input_hash=sanitizer.salted_hash(f"{message}\n{url}", salt),
        redacted_preview=sanitizer.preview(message or url, current_app.config["PREVIEW_LENGTH"]),
        risk_level=result.level,
        risk_score=result.score,
        triggered_signals_json=json.dumps(result_to_history(result)),
    ))
    AppCounter.increment("total_checks")
    db.session.commit()
