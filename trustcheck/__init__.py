"""TrustCheck application factory."""
from __future__ import annotations

import logging
import os

from flask import Flask, Request, jsonify, render_template, request
from flask_wtf.csrf import CSRFError
from sqlalchemy import text
from werkzeug.security import generate_password_hash

from config import CONFIGS
from .db import db, init_db
from .extensions import csrf, limiter

CSP = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.jsdelivr.net; "
    "style-src 'self' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com https://cdn.jsdelivr.net; "
    "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
    "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)

NAV_ITEMS = [
    ("home.index", "Home", "house-door"),
    ("checker.index", "Scam Checker", "shield-check"),
    ("call.index", "Call Checker", "telephone-x"),
    ("payment.index", "Payment Safety", "credit-card-2-front"),
    ("loan.index", "Loan Checker", "calculator"),
    ("community.index", "Community Alerts", "people"),
    ("insights.index", "Scam Insights", "bar-chart-line"),
    ("safety.index", "Safety Centre", "life-preserver"),
]


class TrustCheckRequest(Request):
    """Allows a larger request body only for call-recording uploads."""

    @property
    def max_content_length(self) -> int | None:
        from flask import current_app

        if self.method == "POST" and self.path.rstrip("/") == "/call":
            return current_app.config["CALL_AUDIO_MAX_BYTES"]
        return super().max_content_length

    @max_content_length.setter
    def max_content_length(self, value: int | None) -> None:
        Request.max_content_length.fset(self, value)


def create_app(config_name: str | None = None) -> Flask:
    config_name = config_name or os.environ.get("TRUSTCHECK_ENV", "development")
    config_cls = CONFIGS[config_name]
    if hasattr(config_cls, "validate"):
        config_cls.validate()

    app = Flask(__name__, instance_relative_config=False)
    app.request_class = TrustCheckRequest
    app.config.from_object(config_cls)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    if app.config["SECRET_KEY"].startswith("dev-insecure") and config_name != "testing":
        app.logger.warning("Using development SECRET_KEY/HASH_SALT – set them in .env for real use.")

    # Admin password is kept only as a hash in memory.
    pwd = app.config.get("ADMIN_PASSWORD") or ""
    app.config["ADMIN_PASSWORD_HASH"] = generate_password_hash(pwd) if pwd else None
    app.config["ADMIN_PASSWORD"] = None

    os.makedirs(os.path.join(os.path.dirname(app.root_path), "instance"), exist_ok=True)
    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    from . import i18n
    i18n.init_app(app)
    _register_blueprints(app)
    _register_security(app)
    _register_errors(app)
    _register_template_helpers(app)

    @app.get("/health")
    def health():
        try:
            db.session.execute(text("SELECT 1"))
            db_ok = True
        except Exception:  # pragma: no cover - reported, not raised
            db_ok = False
        return jsonify(status="ok" if db_ok else "degraded", database=db_ok), 200 if db_ok else 503

    init_db(app)
    return app


def _register_blueprints(app: Flask) -> None:
    from .blueprints import admin, call, checker, community, home, insights, loan, payment, safety

    for module in (home, checker, call, payment, loan, community, insights, safety, admin):
        app.register_blueprint(module.bp)


def _register_security(app: Flask) -> None:
    @app.after_request
    def secure_headers(response):
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if request.is_secure:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        # Results pages contain user input – never cache them.
        if request.method == "POST" or request.path.startswith("/admin"):
            response.headers["Cache-Control"] = "no-store"
        return response


def _register_errors(app: Flask) -> None:
    from .i18n import gettext as _

    def page(code: int, title: str, message: str, **params):
        return render_template("errors/error.html", code=code, title=_(title), message=_(message, **params)), code

    @app.errorhandler(400)
    def bad_request(_e):
        return page(400, "Something wasn't right", "We couldn't process that request. Please check the form and try again.")

    @app.errorhandler(CSRFError)
    def csrf_error(_e):
        return page(400, "Your session expired", "For your security the form expired. Please go back, refresh the page and try again.")

    @app.errorhandler(404)
    def not_found(_e):
        return page(404, "Page not found", "The page you were looking for doesn't exist or has moved.")

    @app.errorhandler(413)
    def too_large(_e):
        if request.path.rstrip("/") == "/call":
            return page(413, "That recording is too large",
                        "Please upload a recording under %(mb)s MB, trim it to the suspicious part, or type what you heard.",
                        mb=app.config["CALL_AUDIO_MAX_BYTES"] // (1024 * 1024))
        return page(413, "That was too long", "The text you submitted is too long. Please shorten it and try again.")

    @app.errorhandler(429)
    def rate_limited(_e):
        return page(429, "Please slow down", "You've made a lot of requests in a short time. Please wait a minute and try again.")

    @app.errorhandler(500)
    def server_error(_e):
        db.session.rollback()
        return page(500, "Something went wrong", "An unexpected error occurred on our side. Please try again in a moment.")


def _register_template_helpers(app: Flask) -> None:
    from .services.sanitizer import defang_url

    @app.context_processor
    def inject_globals():
        return {"nav_items": NAV_ITEMS, "enable_accounts": app.config["ENABLE_ACCOUNTS"]}

    @app.template_filter("defang")
    def defang_filter(value):
        return defang_url(value or "")

    @app.template_filter("inr")
    def inr_filter(value):
        """Indian digit grouping: 1234567.5 -> ₹12,34,567.50"""
        if value is None:
            return "—"
        negative = value < 0
        whole, _, frac = f"{abs(value):.2f}".partition(".")
        if len(whole) > 3:
            head, tail = whole[:-3], whole[-3:]
            groups = []
            while len(head) > 2:
                groups.insert(0, head[-2:])
                head = head[:-2]
            if head:
                groups.insert(0, head)
            whole = ",".join(groups + [tail])
        out = f"₹{whole}" + (f".{frac}" if frac != "00" else "")
        return f"-{out}" if negative else out

    @app.template_filter("risk_class")
    def risk_class(level: str) -> str:
        return {"Low": "low", "Medium": "medium", "High": "high"}.get(level, "medium")
