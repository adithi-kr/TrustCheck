"""Find every English string the translated pages can show.

    python -m trustcheck.i18n_extract            # report missing translations
    python -m trustcheck.i18n_extract --missing kn > missing-kn.json

Sources:
* ``_('…')`` / ``_h('…')`` literals in templates (admin pages excluded);
* ``_()``, ``ValidationError()``, ``TranscriptionError()`` and error-page
  literals in Python code;
* dynamic text: form labels and choices, rule explanations and actions,
  category names, call-checker checkboxes, statuses and channel names;
* payment/loan results: ``Finding``/``Concern`` titles and detail templates,
  next steps, reminders, permission and collection-term texts;
* Safety Centre content from ``seed/awareness_resources.json``.
"""
from __future__ import annotations

import ast
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "trustcheck")

_TPL_LITERAL = re.compile(r"""\b_h?\(\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")""")
_PY_CALLS = {"_": (0,), "gettext": (0,), "ValidationError": (0,), "TranscriptionError": (0,), "page": (1, 2)}


def _unescape(s: str) -> str:
    return re.sub(r"\\(.)", r"\1", s)


def template_strings() -> set[str]:
    out: set[str] = set()
    for path in glob.glob(os.path.join(PKG, "templates", "**", "*.html"), recursive=True):
        if os.sep + "admin" + os.sep in path:
            continue
        with open(path, encoding="utf-8") as fh:
            for m in _TPL_LITERAL.finditer(fh.read()):
                out.add(_unescape(m.group(1) if m.group(1) is not None else m.group(2)))
    return out


def python_strings() -> set[str]:
    out: set[str] = set()
    for path in glob.glob(os.path.join(PKG, "**", "*.py"), recursive=True):
        if path.endswith(("i18n_extract.py",)) or os.sep + "admin.py" in path:
            continue
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            for idx in _PY_CALLS.get(name, ()):
                if idx < len(node.args) and isinstance(node.args[idx], ast.Constant) and isinstance(node.args[idx].value, str):
                    out.add(node.args[idx].value)
    return out


# Result builders in these service files: (call name -> positional args holding English text).
_SERVICE_FILES = ("payment_checker.py", "loan_calculator.py")
_SERVICE_CALLS = {"Finding": (1, 2), "Concern": (1, 2), "append": (0,), "ValueError": (0,)}


def service_strings() -> set[str]:
    out: set[str] = set()
    for name in _SERVICE_FILES:
        with open(os.path.join(PKG, "services", name), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            call = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            for idx in _SERVICE_CALLS.get(call, ()):
                if idx < len(node.args) and isinstance(node.args[idx], ast.Constant) and isinstance(node.args[idx].value, str):
                    out.add(node.args[idx].value)
    sys.path.insert(0, ROOT)
    from trustcheck.i18n import MONTHS
    from trustcheck.services import loan_calculator as loan
    from trustcheck.services import payment_checker as pay

    out |= {pay.SELF_CONFIRMING, pay.NO_TRUSTED_ID, pay.PHONE_LOOKUP_STEP}
    out |= set(loan.SUMMARY_LEVELS) | set(loan.REMINDERS) | set(MONTHS)
    for label, sev, detail in loan.PERMISSIONS.values():
        out |= {loan.permission_title(label, sev), detail}
    for label, _sev, detail in loan.COLLECTION_TERMS.values():
        out |= {label, detail}
    return out


def article_strings() -> set[str]:
    """Every visible text in the Safety Centre seed (titles, summaries, steps, lists)."""
    with open(os.path.join(ROOT, "seed", "awareness_resources.json"), encoding="utf-8") as fh:
        rows = json.load(fh)
    out: set[str] = set()

    def walk(value, key=""):
        if isinstance(value, dict):
            for k, v in value.items():
                if k not in ("phone", "todo"):
                    walk(v, k)
        elif isinstance(value, list):
            for v in value:
                walk(v, key)
        elif isinstance(value, str):
            out.add(value)

    for row in rows:
        out |= {row["title"], row["category"]}
        walk(row.get("body") or {})
    return out


def _seed_rules() -> list[dict]:
    rows = []
    for name in ("scam_indicators.json", "call_indicators.json", "regional_indicators.json"):
        with open(os.path.join(ROOT, "seed", name), encoding="utf-8") as fh:
            rows += json.load(fh)
    return rows


def dynamic_strings() -> set[str]:
    sys.path.insert(0, ROOT)
    from wtforms.fields.core import UnboundField

    from trustcheck import NAV_ITEMS, forms
    from trustcheck.models import INDICATOR_TYPES, PATTERN_STATUSES, REPORT_CATEGORIES, SOURCE_CHANNELS
    from trustcheck.services import call_analyzer, scam_analyzer, url_analyzer

    out: set[str] = set()
    out |= {label for _ep, label, _icon in NAV_ITEMS}
    out |= set(scam_analyzer.CATEGORY_PRIORITY) | set(scam_analyzer.CATEGORY_ACTIONS.values())
    out |= {"Suspicious link", "Reported link"}
    out |= {scam_analyzer.ACTION_IF_PAID, scam_analyzer.ACTION_STILL_UNSURE, call_analyzer.CALL_ACTION_IF_PAID}
    out |= {scam_analyzer.REASON_COMBINATION, scam_analyzer.REASON_RAISED_HIGH, scam_analyzer.REASON_RAISED_MEDIUM}
    out |= set(call_analyzer.CALL_ACTIONS_NOTHING_FOUND)
    for label, category, _w, explanation in call_analyzer.CALL_CONTEXT.values():
        out |= {label, category, explanation}
    for row in _seed_rules():
        out |= {row["category"], row["explanation"], row["recommended_action"]}
    for rule in url_analyzer.DEFAULT_RULES.values():
        out |= {rule["explanation"], rule["action"]}
    out |= set(REPORT_CATEGORIES) | set(SOURCE_CHANNELS) | set(INDICATOR_TYPES) | set(PATTERN_STATUSES)
    out |= {"Reviewed", "Pending Review", "Rejected", "New", "Under Review", "Confirmed", "Dismissed"}
    out |= {f"{lvl} risk" for lvl in ("Low", "Medium", "High")}
    out |= {f"{sev} weight" for sev in ("high", "medium", "low")}
    out |= {"High concern", "Medium concern", "Low concern", "Information"}
    out |= {"Match", "Partial match", "Mismatch"}
    # Built-in WTForms messages that contain no numbers.
    out |= {"This field is required.", "Not a valid decimal value.", "Not a valid date value.",
            "Not a valid integer value.", "Not a valid choice.", "The CSRF token is missing."}
    skip = {"AdminLoginForm", "RejectForm", "EditReportForm", "PatternStatusForm", "SimpleActionForm"}
    for name in dir(forms):
        cls = getattr(forms, name)
        if not isinstance(cls, type) or not issubclass(cls, forms.TCForm) or name in skip:
            continue
        for attr in dir(cls):
            field = getattr(cls, attr, None)
            if not isinstance(field, UnboundField):
                continue
            label = field.kwargs.get("label") or (field.args[0] if field.args and isinstance(field.args[0], str) else None)
            if label:
                out.add(label)
            for choice in field.kwargs.get("choices") or []:
                if isinstance(choice, (tuple, list)) and len(choice) > 1:
                    out.add(choice[1])
            for v in field.kwargs.get("validators") or []:
                if isinstance(getattr(v, "message", None), str):
                    out.add(v.message)
    return out


def url_formatted_strings() -> set[str]:
    """Patterns for URL findings built with f-strings (matched by i18n._patterns)."""
    return {
        "Ends in '.%(tld)s', a low-cost domain ending frequently used in scam campaigns.",
        "The website name '%(reg)s' closely resembles '%(look)s' but is not the same website.",
        "Mentions '%(brand)s' but the website (%(reg)s) is not an official %(brand)s domain.",
        "This URL has been reported %(n)s time by the community (reviewed reports).",
        "This URL has been reported %(n)s times by the community (reviewed reports).",
    }


def required_strings() -> set[str]:
    strings = (template_strings() | python_strings() | dynamic_strings() | url_formatted_strings()
               | service_strings() | article_strings())
    return {s for s in strings if s and s.strip() and re.search(r"[A-Za-z]", s)}


def missing(code: str) -> list[str]:
    from trustcheck.i18n import catalog

    have = catalog(code)
    return sorted(s for s in required_strings() if s not in have)


def main(argv: list[str]) -> int:
    from trustcheck.i18n import LANGUAGES

    if len(argv) == 2 and argv[0] == "--missing":
        json.dump({s: "" for s in missing(argv[1])}, sys.stdout, ensure_ascii=False, indent=2)
        return 0
    total = len(required_strings())
    bad = 0
    for code in LANGUAGES:
        if code == "en":
            continue
        gaps = missing(code)
        bad += len(gaps)
        print(f"{code}: {total - len(gaps)}/{total} translated" + (f", {len(gaps)} missing" if gaps else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
