"""Module 02a – Payment Check (in-memory only, nothing is stored)."""
from flask import Blueprint, current_app, render_template

from ..extensions import limiter
from ..forms import PaymentForm
from ..services.payment_checker import PaymentInput, check_payment

bp = Blueprint("payment", __name__, url_prefix="/payment")


def _num(value):
    return float(value) if value is not None else None


@bp.route("/", methods=["GET", "POST"])
@limiter.limit(lambda: current_app.config["RATELIMIT_CHECK"], methods=["POST"])
def index():
    form = PaymentForm()
    result = None
    if form.validate_on_submit():
        data = PaymentInput(
            expected_name=form.expected_name.data.strip(), shown_name=form.shown_name.data.strip(),
            expected_id=(form.expected_id.data or "").strip(), shown_id=(form.shown_id.data or "").strip(),
            expected_amount=_num(form.expected_amount.data), shown_amount=_num(form.shown_amount.data),
            source=form.source.data, intent=form.intent.data, purpose=form.purpose.data,
            pressured=bool(form.pressured.data), details_source=form.details_source.data,
        )
        result = check_payment(data, current_app.config)
    status = 400 if form.is_submitted() and form.errors else 200
    return render_template("payment/index.html", form=form, result=result), status
