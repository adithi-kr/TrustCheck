"""Home page with quick check box, shortcuts and live stats."""
from flask import Blueprint, render_template

from ..forms import CheckForm
from ..models import AppCounter, CommunityReport
from ..services.pattern_monitor import top_category_this_month

bp = Blueprint("home", __name__)


@bp.get("/")
def index():
    stats = {
        "reviewed_reports": CommunityReport.query.filter_by(status="Reviewed").count(),
        "top_category": top_category_this_month(),
        "total_checks": AppCounter.get("total_checks"),
    }
    return render_template("home.html", form=CheckForm(), stats=stats)
