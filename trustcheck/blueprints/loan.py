"""Module 02b – Loan Check."""
import json

from flask import Blueprint, current_app, render_template

from ..db import db
from ..extensions import limiter
from ..forms import LoanForm
from ..models import LoanAssessment
from ..services.loan_calculator import LoanInput, assess_loan

bp = Blueprint("loan", __name__, url_prefix="/loan")


@bp.route("/", methods=["GET", "POST"])
@limiter.limit(lambda: current_app.config["RATELIMIT_CHECK"], methods=["POST"])
def index():
    form = LoanForm()
    result, error, saved = None, None, False
    if form.validate_on_submit():
        data = LoanInput(
            amount=float(form.amount.data), total_repayment=float(form.total_repayment.data),
            processing_fee=float(form.processing_fee.data or 0), other_charges=float(form.other_charges.data or 0),
            interest_rate=float(form.interest_rate.data) if form.interest_rate.data is not None else None,
            frequency=form.frequency.data, duration_value=form.duration_value.data,
            duration_unit=form.duration_unit.data, due_date=form.due_date.data,
            permissions=form.permissions.data or [], collection_terms=form.collection_terms.data or [],
            collection_text=form.collection_text.data or "", advance_fee=bool(form.advance_fee.data),
        )
        try:
            result = assess_loan(data, current_app.config)
        except ValueError as exc:
            error = str(exc)
        if result and form.save_summary.data:
            db.session.add(LoanAssessment(summary_json=json.dumps(result.to_summary())))
            db.session.commit()
            saved = True
    status = 400 if form.is_submitted() and (form.errors or error) else 200
    return render_template("loan/index.html", form=form, result=result, error=error, saved=saved), status
