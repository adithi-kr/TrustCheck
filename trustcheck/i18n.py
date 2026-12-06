"""Lightweight interface translation (English, Kannada, Hindi).

Catalogs are plain JSON files keyed by the English text:

    trustcheck/translations/<code>/*.json   {"Scam Checker": "ವಂಚನೆ ಪರಿಶೀಲಕ", ...}

All files in a language folder are merged. Anything missing falls back to the
English text, so a gap never breaks a page. Because keys are the English
strings, dynamic content (rule explanations, actions, category names) can be
translated at render time just by adding entries – the analysers stay
language-independent.

The chosen language is kept in a functional ``lang`` cookie (no tracking).
Set ENABLE_LANGUAGES=false to hide the switcher and serve English only.
"""
from __future__ import annotations

import glob
import json
import os
import re
from functools import lru_cache
from urllib.parse import urlsplit

from flask import Blueprint, current_app, g, has_request_context, redirect, request
from markupsafe import Markup, escape

# code -> (English name, native name, html lang)
LANGUAGES = {
    "en": ("English", "English", "en"),
    "kn": ("Kannada", "ಕನ್ನಡ", "kn"),
    "hi": ("Hindi", "हिन्दी", "hi"),
}
DEFAULT_LANG = "en"
COOKIE = "lang"
TRANSLATIONS_DIR = os.path.join(os.path.dirname(__file__), "translations")

bp = Blueprint("i18n", __name__)


def _catalog_signature(code: str) -> tuple:
    files = sorted(glob.glob(os.path.join(TRANSLATIONS_DIR, code, "*.json")))
    return tuple((f, os.path.getmtime(f)) for f in files)


@lru_cache(maxsize=16)
def _load(code: str, signature: tuple) -> dict[str, str]:
    catalog: dict[str, str] = {}
    for path, _mtime in signature:
        with open(path, encoding="utf-8") as fh:
            catalog.update({k: v for k, v in json.load(fh).items() if v})
    return catalog


def catalog(code: str) -> dict[str, str]:
    if code == DEFAULT_LANG:
        return {}
    return _load(code, _catalog_signature(code))


_PLACEHOLDER = re.compile(r"%\((\w+)\)s")


@lru_cache(maxsize=16)
def _patterns(code: str, signature: tuple) -> list[tuple[re.Pattern, str]]:
    """Catalog keys with %(name)s placeholders, compiled to regexes.

    Lets already-formatted English text (e.g. "Ends in '.xyz', a low-cost …"
    built by a service) be matched and translated with its values kept.
    """
    out = []
    for key, value in _load(code, signature).items():
        if "%(" not in key:
            continue
        seen: set[str] = set()
        parts, pos = [], 0
        for m in _PLACEHOLDER.finditer(key):
            parts.append(re.escape(key[pos:m.start()]))
            name = m.group(1)
            parts.append(f"(?P={name})" if name in seen else f"(?P<{name}>.+?)")
            seen.add(name)
            pos = m.end()
        parts.append(re.escape(key[pos:]))
        out.append((re.compile("^" + "".join(parts) + "$", re.S), value))
    return out


def _translate_formatted(code: str, text: str) -> str | None:
    for regex, value in _patterns(code, _catalog_signature(code)):
        m = regex.match(text)
        if m:
            try:
                return value % m.groupdict()
            except (KeyError, ValueError, TypeError):
                return None
    return None


def enabled() -> bool:
    return bool(current_app.config.get("ENABLE_LANGUAGES", True))


def get_locale() -> str:
    if not has_request_context() or not enabled():
        return DEFAULT_LANG
    if "lang" not in g:
        code = request.cookies.get(COOKIE, DEFAULT_LANG)
        g.lang = code if code in LANGUAGES else DEFAULT_LANG
    return g.lang


def gettext(text: str, **params) -> str:
    """Translate ``text`` (an English string) and fill in ``%(name)s`` params."""
    if not text:
        return text or ""
    code = get_locale()
    translated = catalog(code).get(text)
    if translated is None:
        translated = (_translate_formatted(code, text) if code != DEFAULT_LANG and not params else None) or text
    if params:
        try:
            return translated % params
        except (KeyError, ValueError, TypeError):
            return text % params
    return translated


def gettext_html(text: str, **params) -> Markup:
    """Like ``gettext`` for catalog strings containing trusted HTML (<strong>…).

    Parameters are escaped; only the catalog text itself may contain markup.
    """
    translated = catalog(get_locale()).get(text, text)
    try:
        return Markup(translated) % {k: escape(v) for k, v in params.items()} if params else Markup(translated)
    except (KeyError, ValueError, TypeError):
        return Markup(text) % {k: escape(v) for k, v in params.items()} if params else Markup(text)


_ = gettext


def _safe_next(target: str | None) -> str:
    """Only allow redirects back to a path on this site."""
    if not target:
        return "/"
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    return target


@bp.get("/lang/<code>")
def set_language(code: str):
    response = redirect(_safe_next(request.args.get("next")))
    if code in LANGUAGES:
        response.set_cookie(COOKIE, code, max_age=365 * 24 * 3600, httponly=True, samesite="Lax",
                            secure=current_app.config.get("SESSION_COOKIE_SECURE", False))
    return response


MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def date_local(value) -> str:
    """'05 Dec 2026' with the month name in the current language."""
    if not value:
        return ""
    return f"{value.day:02d} {gettext(MONTHS[value.month - 1])} {value.year}"


def init_app(app) -> None:
    app.register_blueprint(bp)
    # Globals (not context-processor values) so imported macros can use them too.
    app.jinja_env.globals.update(_=gettext, _h=gettext_html)
    app.jinja_env.filters["date_local"] = date_local

    @app.context_processor
    def inject_i18n():
        code = get_locale()
        return {"current_lang": code, "html_lang": LANGUAGES[code][2],
                "languages": LANGUAGES, "languages_enabled": enabled()}

    @app.after_request
    def vary_on_language(response):
        response.headers.add("Vary", "Cookie")
        return response


__all__ = ["LANGUAGES", "gettext", "gettext_html", "_", "get_locale", "init_app", "catalog"]
