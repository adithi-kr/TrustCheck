"""Module 03 – Community Scam Alerts.

Flow: form -> server-side redaction preview -> confirm -> stored as
"Pending Review". Only "Reviewed" reports are ever listed publicly.
"""
from __future__ import annotations

from datetime import date

from flask import Blueprint, current_app, redirect, render_template, request, url_for

from ..db import db, utcnow
from ..extensions import limiter
from ..i18n import gettext as _
from ..forms import ReportFilterForm, ReportForm
from ..models import REPORT_CATEGORIES, SOURCE_CHANNELS, CommunityReport
from ..services import sanitizer

bp = Blueprint("community", __name__, url_prefix="/community")


@bp.get("/")
def index():
    form = ReportFilterForm(request.args)
    query = CommunityReport.query.filter(CommunityReport.status == "Reviewed")
    if form.validate():
        if form.category.data:
            query = query.filter(CommunityReport.category == form.category.data)
        if form.indicator_type.data:
            query = query.filter(CommunityReport.indicator_type == form.indicator_type.data)
        if form.q.data:
            like = f"%{form.q.data.strip()}%"
            query = query.filter(db.or_(CommunityReport.description_sanitized.ilike(like),
                                        CommunityReport.indicator_masked.ilike(like),
                                        CommunityReport.report_code.ilike(like)))
        if form.date_from.data:
            query = query.filter(CommunityReport.incident_date >= form.date_from.data)
        if form.date_to.data:
            query = query.filter(CommunityReport.incident_date <= form.date_to.data)
    page = max(request.args.get("page", 1, type=int), 1)
    pagination = query.order_by(CommunityReport.incident_date.desc(), CommunityReport.id.desc()).paginate(
        page=page, per_page=current_app.config["REPORTS_PER_PAGE"], error_out=False)
    filters_active = any(request.args.get(k) for k in ("q", "category", "indicator_type", "date_from", "date_to"))
    args = {k: v for k, v in request.args.items() if k != "page" and v}
    return render_template("community/list.html", form=form, pagination=pagination,
                           filters_active=filters_active, args=args)


def _prepare(form: ReportForm):
    indicator = (form.suspicious_contact.data or "").strip() or (form.suspicious_url.data or "").strip()
    prepared = sanitizer.prepare_report(form.description.data, indicator, current_app.config["HASH_SALT"],
                                        current_app.config["MAX_REPORT_DESCRIPTION"])
    # When both a URL and a contact were given, keep the URL visible in the text (defanged).
    extra_url = None
    if form.suspicious_contact.data and form.suspicious_url.data:
        extra_url = sanitizer.defang_url(form.suspicious_url.data.strip())
    return prepared, extra_url


@bp.route("/report", methods=["GET", "POST"])
@limiter.limit(lambda: current_app.config["RATELIMIT_REPORT"], methods=["POST"],
               exempt_when=lambda: request.form.get("action") in ("prefill", "preview", "edit"))
def report():
    form = ReportForm()
    if request.method == "GET":
        form.incident_date.data = date.today()
        return render_template("community/report.html", form=form)

    action = request.form.get("action", "preview")
    if action == "prefill":
        # Coming from a Scam Checker result: text was already redacted server-side.
        form.description.data = sanitizer.sanitize_description(
            request.form.get("description", ""), current_app.config["MAX_REPORT_DESCRIPTION"]).text
        form.suspicious_url.data = (request.form.get("suspicious_url") or "")[:300]
        form.incident_date.data = date.today()
        form.category.data = "Phishing" if form.suspicious_url.data else "Other"
        if request.form.get("category") in REPORT_CATEGORIES:
            form.category.data = request.form["category"]
        if request.form.get("source_channel") in SOURCE_CHANNELS:
            form.source_channel.data = request.form["source_channel"]
        return render_template("community/report.html", form=form, prefilled=True)

    if not form.validate_on_submit():
        return render_template("community/report.html", form=form), 400
    if form.incident_date.data > date.today():
        form.incident_date.errors.append(_("The incident date can't be in the future."))
        return render_template("community/report.html", form=form), 400

    prepared, extra_url = _prepare(form)
    if action == "edit":
        return render_template("community/report.html", form=form)
    if action != "confirm":
        return render_template("community/preview.html", form=form, prepared=prepared, extra_url=extra_url)

    description = prepared.description
    if extra_url and extra_url not in description:
        description = f"{description}\nLink: {extra_url}"[: current_app.config["MAX_REPORT_DESCRIPTION"]]
    report_row = CommunityReport(
        category=form.category.data, description_sanitized=description,
        indicator_type=prepared.indicator_type, indicator_masked=prepared.indicator_masked,
        indicator_hash=prepared.indicator_hash, indicator_domain=prepared.indicator_domain,
        source_channel=form.source_channel.data, incident_date=form.incident_date.data,
        status="Pending Review", created_at=utcnow(),
    )
    db.session.add(report_row)
    db.session.flush()
    report_row.report_code = CommunityReport.code_for(report_row.id)
    db.session.commit()
    return redirect(url_for("community.submitted", code=report_row.report_code))


@bp.get("/submitted/<code>")
def submitted(code: str):
    if not code.startswith("R") or not code[1:].isdigit():
        return redirect(url_for("community.index"))
    return render_template("community/submitted.html", code=code)
