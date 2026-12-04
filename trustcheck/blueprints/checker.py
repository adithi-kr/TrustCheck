"""Module 01 – Scam Checker."""
from flask import Blueprint, current_app, render_template

from ..extensions import limiter
from ..forms import CheckForm
from ..services import sanitizer
from ..services.runtime import get_analyzer, record_scan, reported_url_count

bp = Blueprint("checker", __name__, url_prefix="/check")


@bp.get("/")
def index():
    return render_template("checker/index.html", form=CheckForm())


@bp.post("/")
@limiter.limit(lambda: current_app.config["RATELIMIT_CHECK"])
def analyse():
    form = CheckForm()
    if not form.validate_on_submit():
        return render_template("checker/index.html", form=form), 400
    message = (form.message.data or "").strip()
    url = (form.url.data or "").strip()
    result = get_analyzer().analyze(message, url, reported_lookup=reported_url_count)
    record_scan(message, url, result)

    # Pre-filled, already-redacted data for the optional community report.
    report_prefill = {
        "description": sanitizer.sanitize_description(message, current_app.config["MAX_REPORT_DESCRIPTION"]).text,
        "suspicious_url": url or (result.url_results[0].url if result.url_results else ""),
    }
    return render_template("checker/result.html", result=result, message=message, url=url,
                           prefill=report_prefill, form=CheckForm())
