"""Minimal moderation area: env-password login, report review, pattern review."""
from __future__ import annotations

import secrets
import time
from functools import wraps

from flask import (Blueprint, abort, current_app, flash, redirect, render_template, request, session,
                   url_for)
from werkzeug.security import check_password_hash

from ..db import db, utcnow
from ..extensions import limiter
from ..forms import (AdminLoginForm, EditReportForm, PatternStatusForm, RejectForm, SimpleActionForm)
from ..models import CommunityReport, ScamPattern
from ..services import pattern_monitor, sanitizer

bp = Blueprint("admin", __name__, url_prefix="/admin")


def _session_valid() -> bool:
    started = session.get("admin_since", 0)
    lifetime = current_app.config["PERMANENT_SESSION_LIFETIME"]
    lifetime = lifetime.total_seconds() if hasattr(lifetime, "total_seconds") else lifetime
    return bool(session.get("is_admin")) and time.time() - started < lifetime


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not _session_valid():
            session.clear()
            return redirect(url_for("admin.login", next=request.path))
        return view(*args, **kwargs)
    return wrapper


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit(lambda: current_app.config["RATELIMIT_LOGIN"], methods=["POST"])
def login():
    pwd_hash = current_app.config.get("ADMIN_PASSWORD_HASH")
    form = AdminLoginForm()
    if form.validate_on_submit():
        if pwd_hash and check_password_hash(pwd_hash, form.password.data):
            session.clear()  # fresh session on privilege change
            session.permanent = True
            session["is_admin"] = True
            session["admin_since"] = time.time()
            session["admin_nonce"] = secrets.token_hex(16)
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/admin") and not nxt.startswith("//") else url_for("admin.dashboard"))
        flash("Incorrect password.", "danger")
    return render_template("admin/login.html", form=form, enabled=bool(pwd_hash))


@bp.post("/logout")
def logout():
    SimpleActionForm().validate_on_submit()  # CSRF check
    session.clear()
    flash("Signed out.", "info")
    return redirect(url_for("home.index"))


@bp.get("/")
@admin_required
def dashboard():
    tab = request.args.get("tab", "pending")
    pending = CommunityReport.query.filter_by(status="Pending Review").order_by(CommunityReport.created_at).all()
    recent = (CommunityReport.query.filter(CommunityReport.status != "Pending Review")
              .order_by(CommunityReport.reviewed_at.desc().nullslast()).limit(15).all())
    patterns = (ScamPattern.query.filter(ScamPattern.occurrence_count > 0)
                .order_by(ScamPattern.occurrence_count.desc()).all())
    counts = {s: CommunityReport.query.filter_by(status=s).count() for s in ("Pending Review", "Reviewed", "Rejected")}
    return render_template("admin/dashboard.html", tab=tab, pending=pending, recent=recent, patterns=patterns,
                           counts=counts, reject_form=RejectForm(), action_form=SimpleActionForm(),
                           pattern_form=PatternStatusForm())


def _get_report(report_id: int) -> CommunityReport:
    report = db.session.get(CommunityReport, report_id)
    if report is None:
        abort(404)
    return report


@bp.post("/report/<int:report_id>/approve")
@admin_required
def approve(report_id: int):
    if not SimpleActionForm().validate_on_submit():
        abort(400)
    return _approve_now(_get_report(report_id))


@bp.post("/report/<int:report_id>/reject")
@admin_required
def reject(report_id: int):
    form = RejectForm()
    if not form.validate_on_submit():
        flash("Please give a reason for rejecting.", "warning")
        return redirect(url_for("admin.dashboard"))
    report = _get_report(report_id)
    report.status, report.reviewed_at = "Rejected", utcnow()
    report.reject_reason = sanitizer.redact_text(form.reason.data).text
    db.session.commit()
    pattern_monitor.refresh_patterns(current_app.config)
    flash(f"{report.report_code} rejected.", "info")
    return redirect(url_for("admin.dashboard"))


@bp.route("/report/<int:report_id>/edit", methods=["GET", "POST"])
@admin_required
def edit(report_id: int):
    report = _get_report(report_id)
    form = EditReportForm(obj=None if request.method == "POST" else report)
    if request.method == "GET":
        form.description.data = report.description_sanitized
    if form.validate_on_submit():
        # Re-run redaction so an admin edit can never re-introduce secrets.
        report.category = form.category.data
        report.description_sanitized = sanitizer.sanitize_description(
            form.description.data, current_app.config["MAX_REPORT_DESCRIPTION"]).text
        if form.indicator_masked.data is not None:
            report.indicator_masked = sanitizer.redact_text(form.indicator_masked.data).text or None
        db.session.commit()
        flash(f"{report.report_code} updated.", "success")
        if request.form.get("approve_after"):
            return _approve_now(report)
        return redirect(url_for("admin.dashboard"))
    return render_template("admin/edit_report.html", form=form, report=report, action_form=SimpleActionForm())


def _approve_now(report: CommunityReport):
    report.status, report.reviewed_at, report.reject_reason = "Reviewed", utcnow(), None
    db.session.commit()
    pattern_monitor.refresh_patterns(current_app.config)
    flash(f"{report.report_code} approved and published. Patterns refreshed.", "success")
    return redirect(url_for("admin.dashboard"))


@bp.post("/patterns/refresh")
@admin_required
def refresh_patterns():
    if not SimpleActionForm().validate_on_submit():
        abort(400)
    n = pattern_monitor.refresh_patterns(current_app.config)
    flash(f"Patterns refreshed: {n} recurring indicator(s).", "success")
    return redirect(url_for("admin.dashboard", tab="patterns"))


@bp.post("/pattern/<int:pattern_id>/status")
@admin_required
def pattern_status(pattern_id: int):
    form = PatternStatusForm()
    pattern = db.session.get(ScamPattern, pattern_id)
    if pattern is None:
        abort(404)
    if form.validate_on_submit():
        pattern.review_status = form.status.data
        db.session.commit()
        flash(f"Pattern marked {form.status.data}.", "success")
    return redirect(url_for("admin.dashboard", tab="patterns"))
