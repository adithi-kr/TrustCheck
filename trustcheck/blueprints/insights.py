"""Module 04 – public Scam Insights (reviewed reports only)."""
from flask import Blueprint, current_app, render_template

from ..i18n import gettext as _
from ..services.pattern_monitor import insights_data

bp = Blueprint("insights", __name__, url_prefix="/insights")


@bp.get("/")
def index():
    data = insights_data(current_app.config)
    if data.get("total"):
        # Chart labels are drawn by JavaScript, so translate them here.
        for key in ("categories", "channels"):
            data[key]["labels"] = [_(label) for label in data[key]["labels"]]
        data["i18n"] = {"reviewed": _("Reviewed reports"), "reports": _("Reports")}
    return render_template("insights/index.html", data=data)
