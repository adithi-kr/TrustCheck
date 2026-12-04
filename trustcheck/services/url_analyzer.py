"""Static URL analysis. URLs are parsed as text only – they are NEVER fetched.

Default rules live in ``DEFAULT_RULES``; rows in ``scam_indicators`` with
``pattern_type='url_rule'`` and a matching ``pattern`` key override the
weight, explanation and recommended action, so admins can tune them in data.
"""
from __future__ import annotations

import difflib
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Callable, Iterable
from urllib.parse import unquote, urlsplit

from .sanitizer import defang_url

URL_IN_TEXT = re.compile(
    r"((?:https?://|hxxps?://|www\.)[^\s<>\"'()]+"
    r"|\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)*\.[a-z]{2,24}(?:/[^\s<>\"'()]*)?)",
    re.I,
)
# Common words that look like bare domains in prose ("e.g", "a.m") are excluded
# by requiring a known-looking TLD of 2-24 letters and at least one letter host.
_PROSE_FALSE_POSITIVES = {"e.g", "i.e", "a.m", "p.m", "rs.", "no."}
_HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("@", "a"), ("i", "l")]

DEFAULT_RULES: dict[str, dict] = {
    "shortener": {"weight": 12, "explanation": "Uses a link shortener, which hides the real destination.",
                  "action": "Do not open shortened links from unknown senders. Ask the sender for the official website instead."},
    "ip_host": {"weight": 25, "explanation": "Uses a raw IP address instead of a website name. Genuine banks and companies use named domains.",
                "action": "Do not open the link or enter any details."},
    "many_subdomains": {"weight": 10, "explanation": "Has an unusually long chain of sub-domains, often used to make a fake link look official.",
                        "action": "Read the part just before the first single '/' – that is the real website."},
    "long_url": {"weight": 6, "explanation": "The link is very long, which can be used to hide the real website name.",
                 "action": "Type the official website address yourself instead of following the link."},
    "at_symbol": {"weight": 20, "explanation": "Contains an '@' sign; everything before it is ignored by the browser, a classic disguise trick.",
                  "action": "Do not open the link."},
    "punycode": {"weight": 25, "explanation": "Uses look-alike international characters (punycode/IDN) that can imitate a real brand's spelling.",
                 "action": "Do not open the link. Type the brand's address yourself."},
    "suspicious_tld": {"weight": 12, "explanation": "Ends in a low-cost domain ending that is frequently used in scam campaigns.",
                       "action": "Treat the link with caution and verify the organisation through its official website."},
    "brand_in_domain": {"weight": 22, "explanation": "Contains a well-known brand name, but the website does not belong to that brand.",
                        "action": "Do not enter any details. Open the brand's official app or type its website yourself."},
    "typosquat": {"weight": 25, "explanation": "The website name is a near-copy of a well-known brand (a typo-squat / lookalike).",
                  "action": "Do not open the link. Check the spelling of the website carefully."},
    "no_https": {"weight": 8, "explanation": "The link does not use a secure (https) connection.",
                 "action": "Never enter passwords, OTPs or card details on a non-https page."},
    "path_keywords": {"weight": 8, "explanation": "The link contains words like 'login', 'verify', 'kyc' or 'claim' that scam pages use to collect details.",
                      "action": "Do not log in or enter details through a link received in a message."},
    "apk_download": {"weight": 30, "explanation": "The link points to an Android app file (.apk) outside the Play Store. Such apps can take control of your phone.",
                     "action": "Do not download or install it. Delete the file if already downloaded."},
    "reported": {"weight": 35, "explanation": "This link (or its website) matches links reported by the community and reviewed by moderators.",
                 "action": "Do not open the link. If you already did, follow the 'I clicked a suspicious link' checklist."},
}


@dataclass
class UrlFinding:
    rule: str
    category: str
    weight: int
    explanation: str
    action: str
    snippet: str


@dataclass
class UrlAnalysis:
    url: str
    defanged: str
    host: str
    findings: list[UrlFinding] = field(default_factory=list)
    reported_count: int = 0

    @property
    def score(self) -> int:
        return sum(f.weight for f in self.findings)


class UrlAnalyzer:
    """Rule-based static URL analyser."""

    def __init__(self, config: dict, rule_overrides: Iterable[dict] | None = None):
        self.cfg = config
        self.rules = {k: dict(v) for k, v in DEFAULT_RULES.items()}
        for row in rule_overrides or []:
            key = row.get("pattern")
            if key in self.rules:
                self.rules[key].update({
                    "weight": int(row.get("risk_weight", self.rules[key]["weight"])),
                    "explanation": row.get("explanation") or self.rules[key]["explanation"],
                    "action": row.get("recommended_action") or self.rules[key]["action"],
                })
        self.shorteners = {s.lower() for s in config["URL_SHORTENERS"]}
        self.tlds = {t.lower().lstrip(".") for t in config["SUSPICIOUS_TLDS"]}
        self.brands: dict[str, list[str]] = config["KNOWN_BRANDS"]
        self.official_domains = {d for domains in self.brands.values() for d in domains}
        self.multi_suffixes = set(config["MULTI_PART_SUFFIXES"])

    # ----------------------------------------------------------------- helpers
    @staticmethod
    def extract_urls(text: str, limit: int = 5) -> list[str]:
        """Find URL-like strings inside free text (deduplicated, ordered)."""
        found: list[str] = []
        for match in URL_IN_TEXT.finditer(text or ""):
            candidate = match.group(0).rstrip(".,;:!?)]}'\"")
            low = candidate.lower()
            if low in _PROSE_FALSE_POSITIVES or "@" in candidate.split("/")[0] and "://" not in candidate:
                continue  # e-mail address / UPI ID, not a URL
            if re.fullmatch(r"[\d.]+", low.split("/")[0]) and not re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", low.split("/")[0]):
                continue  # amounts like 1.500
            if low not in (u.lower() for u in found):
                found.append(candidate)
            if len(found) >= limit:
                break
        return found

    def registrable_domain(self, host: str) -> str:
        labels = host.split(".")
        if len(labels) >= 3 and ".".join(labels[-2:]) in self.multi_suffixes:
            return ".".join(labels[-3:])
        return ".".join(labels[-2:])

    @staticmethod
    def deglyph(text: str) -> str:
        out = text.lower()
        for src, dst in _HOMOGLYPHS:
            out = out.replace(src, dst)
        return out

    def _finding(self, rule: str, snippet: str, explanation: str | None = None) -> UrlFinding:
        r = self.rules[rule]
        return UrlFinding(rule, "Suspicious link", r["weight"], explanation or r["explanation"], r["action"], snippet)

    def _is_official(self, host: str) -> bool:
        return any(host == d or host.endswith("." + d) for d in self.official_domains)

    # ------------------------------------------------------------------- main
    def analyze(self, url: str, reported_lookup: Callable[[str, str], int] | None = None) -> UrlAnalysis:
        """Analyse one URL. ``reported_lookup(normalised_url, host)`` returns a count."""
        original = (url or "").strip()
        raw = re.sub(r"^hxxp", "http", original, flags=re.I).replace("[.]", ".")
        has_scheme = bool(re.match(r"^[a-z][a-z0-9+.-]*://", raw, re.I))
        parsed = urlsplit(raw if has_scheme else "http://" + raw)
        netloc = parsed.netloc
        host = (parsed.hostname or "").lower().rstrip(".")
        result = UrlAnalysis(url=original, defanged=defang_url(original), host=host)
        f = result.findings

        if "@" in netloc:
            f.append(self._finding("at_symbol", netloc))
        if self._is_ip(host):
            f.append(self._finding("ip_host", host))
        if has_scheme and parsed.scheme.lower() == "http":
            f.append(self._finding("no_https", "http://"))

        bare = host[4:] if host.startswith("www.") else host
        reg = self.registrable_domain(bare) if bare else ""
        official = self._is_official(bare)

        if bare in self.shorteners or reg in self.shorteners:
            f.append(self._finding("shortener", bare))
        if "xn--" in bare or any(ord(ch) > 127 for ch in bare):
            f.append(self._finding("punycode", bare))
        tld = bare.rsplit(".", 1)[-1] if "." in bare else ""
        if tld in self.tlds:
            f.append(self._finding("suspicious_tld", "." + tld,
                                   f"Ends in '.{tld}', a low-cost domain ending frequently used in scam campaigns."))
        sub_labels = bare[: -len(reg)].rstrip(".").split(".") if reg and bare != reg else []
        if len([s for s in sub_labels if s]) >= self.cfg["URL_MAX_SUBDOMAINS"]:
            f.append(self._finding("many_subdomains", bare))
        if len(original) > self.cfg["URL_MAX_LENGTH_OK"]:
            f.append(self._finding("long_url", original[:40] + "…"))

        if bare and not official and not self._is_ip(host):
            # The more specific lookalike check runs first; otherwise look for a
            # brand name embedded in an unrelated domain.
            look = self._typosquat(reg)
            brand = None if look else self._brand_in_host(bare)
            if look:
                f.append(self._finding("typosquat", reg,
                                       f"The website name '{reg}' closely resembles '{look}' but is not the same website."))
            elif brand:
                f.append(self._finding("brand_in_domain", brand,
                                       f"Mentions '{brand.upper()}' but the website ({reg}) is not an official {brand.upper()} domain."))

        path = unquote(parsed.path + "?" + parsed.query).lower()
        if re.search(r"\.apk\b", path):
            f.append(self._finding("apk_download", ".apk"))
        if not official:
            words = [w for w in self.cfg["URL_PATH_KEYWORDS"] if re.search(rf"(?<![a-z]){re.escape(w)}(?![a-z])", path + " " + bare.replace("-", " ").replace(".", " "))]
            if words:
                f.append(self._finding("path_keywords", ", ".join(words[:4])))

        if reported_lookup and bare:
            from .sanitizer import normalize_url
            normalized, nhost = normalize_url(raw)
            count = reported_lookup(normalized, nhost)
            if count:
                result.reported_count = count
                f.append(self._finding("reported", bare,
                                       f"This URL has been reported {count} time{'s' if count != 1 else ''} by the community (reviewed reports)."))
        return result

    # ------------------------------------------------------------ rule logic
    @staticmethod
    def _is_ip(host: str) -> bool:
        if not host:
            return False
        try:
            ipaddress.ip_address(host.strip("[]"))
            return True
        except ValueError:
            return host.isdigit() and len(host) >= 8  # decimal-encoded IPv4

    def _brand_in_host(self, host: str) -> str | None:
        tokens = re.split(r"[.\-_]", host)
        joined = host.replace("-", "").replace(".", "")
        for brand in self.brands:
            if brand in tokens:
                return brand
            if len(brand) >= 4 and any(t.startswith(brand) or t.endswith(brand) for t in tokens):
                return brand
            if len(brand) >= 5 and brand in joined:
                return brand
            # Lookalike spelling inside the host, e.g. "netf1ix" or "paytrn".
            if len(brand) >= 5 and self.deglyph(brand) in self.deglyph(joined):
                return brand
        return None

    def _typosquat(self, reg: str) -> str | None:
        label = reg.split(".")[0]
        if len(label) < 4:
            return None
        glyph_label = self.deglyph(label)
        for official in self.official_domains:
            olabel = official.split(".")[0]
            if label == olabel:
                return official  # same name, different (non-official) ending
            if glyph_label == self.deglyph(olabel):
                return official
            ratio = difflib.SequenceMatcher(None, label, olabel).ratio()
            if ratio >= self.cfg["URL_TYPOSQUAT_RATIO"] and abs(len(label) - len(olabel)) <= 2:
                return official
        return None
