"""Hindi and Kannada scam rules (``seed/regional_indicators.json``).

Each rule mirrors an English rule and reuses its category, weight,
explanation and action, so results read the same in every language and are
already translated. Rules are read from the JSON file at runtime (like the
call rules), so editing the file takes effect without re-seeding.

Python's ``\\b`` treats Indic vowel signs as non-letters and would split
words in the middle, so ``\\b`` in these patterns is rewritten to a boundary
that counts Devanagari and Kannada characters as letters. Patterns are also
folded like the user's text (nukta, chandrabindu, invisible joiners).
"""
from __future__ import annotations

import json
import os
from functools import lru_cache

from .scam_analyzer import indic_fold

_LETTER = "[\\w\u0900-\u0963\u0966-\u097f\u0c80-\u0cff]"  # Devanagari/Kannada letters, not the danda (।॥)
INDIC_BOUNDARY = rf"(?:(?<!{_LETTER})(?={_LETTER})|(?<={_LETTER})(?!{_LETTER}))"
SCOPES = ("message", "call")


def prepare_pattern(pattern: str) -> str:
    return indic_fold(pattern).replace(r"\b", INDIC_BOUNDARY)


@lru_cache(maxsize=4)
def _load(path: str, _mtime: float) -> tuple[dict, ...]:
    with open(path, encoding="utf-8") as fh:
        rows = json.load(fh)
    return tuple({**row, "pattern": prepare_pattern(row["pattern"]), "pattern_type": "regex"}
                 for row in rows if row.get("active", True))


def load_regional_indicators(seed_dir: str, scope: str = "message") -> list[dict]:
    """Rules for ``scope`` ("message" rules also apply to calls; pass "call" for call-only rules)."""
    path = os.path.join(seed_dir, "regional_indicators.json")
    if not os.path.exists(path):
        return []
    return [dict(r) for r in _load(path, os.path.getmtime(path)) if r.get("scope", "message") == scope]


__all__ = ["load_regional_indicators", "prepare_pattern", "INDIC_BOUNDARY"]
