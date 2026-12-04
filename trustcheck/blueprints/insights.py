"""Module 04 – public Scam Insights (reviewed reports only)."""
from flask import Blueprint, current_app, render_template

from ..services.pattern_monitor import insights_data

bp = Blueprint("insights", __name__, url_prefix="/insights")


@bp.get("/")
def index():
    return render_template("insights/index.html", data=insights_data(current_app.config))
