"""Module 05 – Safety and Awareness Centre."""
from flask import Blueprint, abort, render_template

from ..models import AwarenessResource

bp = Blueprint("safety", __name__, url_prefix="/safety")


@bp.get("/")
def index():
    resources = AwarenessResource.query.order_by(AwarenessResource.id).all()
    return render_template(
        "safety/index.html",
        checklists=[r for r in resources if r.type == "checklist"],
        articles=[r for r in resources if r.type == "article"],
        official=[r for r in resources if r.type == "official_link"],
    )


@bp.get("/<slug>")
def page(slug: str):
    resource = AwarenessResource.query.filter_by(slug=slug).first()
    if resource is None or resource.type == "official_link":
        abort(404)
    related = (AwarenessResource.query.filter(AwarenessResource.type == "article",
                                              AwarenessResource.slug != slug).limit(3).all())
    official = AwarenessResource.query.filter_by(type="official_link").all()
    return render_template("safety/page.html", r=resource, related=related, official=official)
