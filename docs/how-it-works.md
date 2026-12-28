# How TrustCheck works

Technical details behind the [README](../README.md): scoring rules, languages, payment and loan logic, privacy, and seed data.

---

## 1. How scoring works (Scam Checker)

1. **Normalise** the text. This lower-cases it, applies Unicode NFKC, strips zero-width characters, collapses `k.y.c` → `kyc`, and undoes leetspeak inside words (`0TP` → `otp`, `sh@re` → `share`). Amounts, phone numbers and UPI IDs are left alone.
2. **Match** every active row of `scam_indicators`. Each row is a keyword (word-bounded) or a regex, and has a **category**, **weight (5–40)**, explanation and recommended action. Matches are skipped when:
   - they are preceded by a negation such as "never / do not / don't share". That is safety advice, not a request.
   - they are nested inside a stronger match of the same category.
3. **Analyse links** statically (they are never fetched): shortener, IP host, `@`, punycode/IDN, suspicious TLD, too many sub-domains, very long URL, brand name in a non-brand domain, typosquat (difflib plus homoglyph folding: `rn→m`, `0→o`, `1→l`…), no https, risky path words, `.apk`, and a match against **reviewed** community reports ("This URL has been reported N times").
4. **Score** = sum of weights, with each category capped at `CATEGORY_WEIGHT_CAP` (60), plus `COMBINATION_BONUS` (+10) when 3 or more different categories appear. The total is capped at 100.
5. **Critical signals** force a minimum level. A critical signal is an OTP/PIN/CVV request, a UPI "enter PIN to receive" trick, remote-access apps, or a reviewed-report URL match, each with weight ≥ 25. It forces **at least Medium**, or **High** if any other signal is also present.
6. **Thresholds** (in `config.py`): Low 0–29 · Medium 30–59 · High 60–100.

The results page never says "this is definitely a scam". It says "shows strong signs of…", and always reminds the user that Low risk does not guarantee safety.

### Adding or tuning indicators

Edit `seed/scam_indicators.json` and run `python seed.py --reset`, or insert rows into `scam_indicators` directly. No code changes are needed:

```json
{
  "pattern": "\\b(pay|send)\\s+.{0,30}\\bto\\s+avoid\\b",
  "pattern_type": "regex",
  "category": "Personal payment",
  "explanation": "Asks you to pay to avoid a penalty or problem.",
  "risk_weight": 15,
  "recommended_action": "Do not pay. Verify on the official website.",
  "active": true
}
```

The fields work like this:

- **`pattern_type`** is `keyword` (space-separated words, matched on word boundaries), `regex` (Python `re`, case-insensitive) or `url_rule`. A `url_rule` overrides the weight, explanation or action of a built-in link rule such as `shortener`, `typosquat` or `reported`.
- **`category`** should be one of the existing categories so the action list and Safety Centre links work. The categories are: Credential request, UPI trick, Remote access, KYC threat, Urgency, Impersonation, Reward bait, Fake job, Loan scam, Advance fee, Personal payment, Investment bait and Link prompt.
- **Invalid regexes are skipped**, so they never break checks.
- **After any change, run `pytest`.** The sample-set test protects against false positives.

### Call Checker

The call checker runs the same engine with extra rules from `seed/call_indicators.json` (categories *Family emergency*, *Digital arrest*, *Secrecy demand*, *Money demand*) plus the message rules. Each ticked "what happened on the call" box adds a signal (`CALL_CONTEXT` in `services/call_analyzer.py`), so even a vague description gets a useful result. Strong *Digital arrest*, *Family emergency* and *Secrecy demand* signals force at least Medium, like OTP requests do. Call rules are read from the JSON file at runtime (not the database), so editing the file takes effect without re-seeding.

**Call recordings (optional).** Install `faster-whisper` (`pip install faster-whisper`) to switch on recording upload. Audio is written to a temp file, transcribed **on this server** with Whisper's *translate* mode (so Hindi and other languages come out as English the rules understand), and deleted immediately – only the usual hash and redacted preview of the transcript are kept. The model is chosen with `WHISPER_MODEL`. The default is `medium` (about 1.5 GB, downloaded on first use, a few seconds per short clip on a laptop), the smallest model that understands Kannada; `small` mistranslates Kannada badly but is fine for English and Hindi. Install with `pip install faster-whisper "av<19"`: faster-whisper 1.2 uses an option that PyAV 19 removed. Uploads are limited to `CALL_AUDIO_MAX_BYTES` (20 MB) and `CALL_AUDIO_MAX_SECONDS` (10 min); the larger body size is allowed only on `POST /call/`. Without the package, the upload box is disabled and users type what they heard.

### Hindi and Kannada input

`seed/regional_indicators.json` holds about 145 Hindi and Kannada rules, including common romanised Kannada such as *"OTP heli"* and *"yarigu helbedi"*. Each rule mirrors an English rule (`mirrors` shows which one) and copies its category, weight, explanation and action. A Kannada message therefore scores like its English equivalent, and its explanation is already translated. `scope` is `message` (used by both checkers) or `call` (Call Checker only). Like the call rules, they are read from the file at runtime and are not editable in the admin panel.

Script-specific handling in `services/scam_analyzer.py` and `services/regional_rules.py`:

- **Word boundaries.** Python's `\b` treats vowel signs (ा, ಿ) as non-letters and would split words in the middle. In these rules, `\b` is rewritten to a boundary that counts Devanagari and Kannada letters (but not the danda `।`). Kannada words take suffixes (ಖಾತೆ**ಗೆ**, ಖಾತೆ**ಯನ್ನು**), so noun stems are usually followed by `\S*` rather than a closing `\b`.
- **Spelling variants.** Text and patterns are folded the same way. The nukta is dropped (ज़ → ज), chandrabindu becomes anusvara (ँ → ं), invisible joiners are removed, and Devanagari and Kannada digits become ASCII.
- **Negation.** In Hindi and Kannada, "don't" comes inside or after the phrase: *"OTP किसी को न बताएं"*, *"OTP ಹಂಚಿಕೊಳ್ಳಬೇಡಿ"*. A match is ignored if मत/न/ना/नहीं appears inside it or in the next word, or if ಬೇಡ/ಬಾರದು appears there. This keeps bank warnings from being flagged. *"नहीं तो"* ("otherwise", as in *"OTP बताइए नहीं तो खाता बंद"*) does not count as a negation. Rules whose phrase is itself a negation, such as secrecy demands (*"मम्मी को मत बताना"*, *"ಯಾರಿಗೂ ಹೇಳಬೇಡಿ"*), set `"negation_ok": true`.

`tests/test_regional_rules.py` contains example scams and benign messages in both languages. When you add a rule, add a scam example and a harmless lookalike. The rules were written without native-speaker review, so have fluent speakers try real messages before relying on them. Call recordings are translated to English by Whisper, which handles Hindi better than Kannada.

Other tunables (thresholds, suspicious TLDs, shorteners, known brands, UPI handles, loan thresholds, the recurring-pattern threshold and rate limits) are all in `config.py`.

---

## 2. Languages (English, ಕನ್ನಡ, हिन्दी)

Users switch the interface language with the switcher in the top bar or sidebar. The choice is kept in a `lang` cookie for one year (`GET /lang/<code>?next=/path`, which only redirects to local paths). Turn the feature off with `ENABLE_LANGUAGES=false`: the switcher disappears and every page is English.

- **What is translated:** all navigation, pages, forms, validation and error messages, the full results of the Scam and Call Checkers (risk level, categories, explanations, actions, score breakdown), the Payment and Loan results (findings with their names, amounts and percentages, next steps, reminders), every Safety Centre checklist and article, the insights charts, the community report options, and month names in dates.
- **What stays as typed:** user input (messages, names, report text) and community reports are never translated. Anything without a translation falls back to English, so a page never breaks. This includes an article an admin has edited, which shows in English until its translation is updated.
- **Input in any of the three languages.** Messages and call descriptions can be typed in English, Hindi (Devanagari), Kannada script, Hinglish or romanised Kannada, or a mix. See *Hindi and Kannada input* in section 1. Anything the user types is shown exactly as they typed it.

The translations live in `trustcheck/translations/<code>/*.json`. They are plain `"English text": "translation"` maps (`ui.json` for the interface, `rules.json` for indicator text, `results.json` for payment/loan results, `articles.json` for Safety Centre content). Keep `%(name)s` placeholders and HTML tags exactly as they appear in the key. Edits take effect on the next request. In templates, wrap text with `_("…")`, or with `_h("…")` when the text contains HTML. Payment and loan findings keep their English text as a template (`detail`) plus the values (`params`), and they are rendered with `_(f.detail, **f.params)`. When you add a finding, pass the numbers and names as params instead of building the sentence with an f-string. Then check coverage:

```bash
python -m trustcheck.i18n_extract            # coverage per language; exits 1 if anything is missing
python -m trustcheck.i18n_extract --missing kn   # print the untranslated strings as JSON to fill in
```

`tests/test_i18n.py` fails if a catalog is incomplete or a placeholder or tag is lost. **The Kannada and Hindi text was machine-drafted and needs review by native speakers before launch.** Until that review is done, non-English pages show a note offering to switch back to English.

---

## 3. Payment and loan logic

**Payment Check** runs in memory only and nothing is stored.

- **Names.** Names are compared after removing case, titles and punctuation. Matching is word-order-insensitive and handles initials ("R K Sharma"). Similarity ≥ 90 % is a Match, 75–89 % a Partial match, and below that a Mismatch. Homoglyph folding catches look-alikes such as `Rohlt Sharrna`.
- **UPI IDs.** It flags a different handle, a look-alike ID or handle, or an unknown handle.
- **Context.** It also flags:
  - a personal-looking ID for a business or official payment
  - a collect request or QR code when the user expects to *receive* money
  - an amount mismatch
  - pressure tactics

**Loan Check** calculates:

- net received = amount − fees − charges
- cost = repayment − net
- cost % = cost ÷ net
- approximate annualised cost = cost % × 365 ÷ days. This is labelled as approximate: it is a simple estimate, not compounded.
- daily cost

It flags short and expensive loans, upfront fees above 10 %, annualised cost above 36 % ("high compared with typical regulated lending"), an undisclosed or inconsistent interest rate, an advance fee, unnecessary permissions (contacts, gallery, SMS, call logs…), and harassment-style collection terms. The output always says **"concerning terms"**. It never calls a lender fraudulent, and it reminds users to verify the lender through official RBI sources.

---

## 4. Privacy and security

- **Never stored:** full messages, OTPs, PINs, CVVs, passwords, or card and account numbers.
  - `scan_history` keeps only a salted hash, a 60-character redacted preview, the risk level and the triggered categories. Rows are deleted after 30 days, with cleanup on every startup.
  - A separate counter keeps the "total checks" statistic.
- **Redaction** (`services/sanitizer.py`) removes:
  - OTP/PIN-like codes near trigger words
  - CVVs
  - 12–19 digit card numbers (Luhn check)
  - Aadhaar-like numbers and account numbers
  - PAN and e-mail addresses
  - names introduced by honorifics or "my name is"

  Phone numbers (`98XXXXX210`) and UPI IDs (`re***@ybl`) are masked, and the user sees a preview before submitting.
- **Hashing.** Indicators are stored masked, plus a salted SHA-256 hash for duplicate detection.
- **Links are never fetched, and never auto-linked.** They are shown defanged (`hxxp://example[.]com`).
- **Moderation.** Only `Reviewed` reports are public, and admin edits are re-sanitised.
- **Web security:**
  - Flask-WTF CSRF on every form
  - SQLAlchemy ORM only (parameterised queries)
  - Jinja autoescaping
  - length limits and server-side validation
  - Flask-Limiter on the check, report and login endpoints
  - a strict CSP with no inline scripts or styles
  - `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`
  - HttpOnly / SameSite cookies, and `Secure` cookies in production
  - `no-store` on POST results and admin pages
  - secrets from the environment only, and no debug mode in production
- No tracking cookies and no third-party analytics.

---

## 5. Seed data

All seed data is **synthetic** and was written for this project.

| File | Contents |
|---|---|
| `seed/scam_indicators.json` | 132 indicators: 119 text rules across 13 signal categories (including Hinglish phrases such as *"block ho jayega"*, *"OTP batao"*, *"ghar baithe"*) and 13 URL-rule overrides |
| `seed/call_indicators.json` | 26 phone-call rules (English and Hinglish) for fake family emergencies, digital arrest, secrecy and money demands, and TRAI/IVR robocalls |
| `seed/regional_indicators.json` | 145 Hindi and Kannada rules, including romanised Kannada. Each one mirrors an English rule. |
| `seed/sample_messages.csv` | 60 labelled messages (35 scam, 25 legitimate) used by the tests |
| `seed/community_reports.json` | **30 synthetic reports** (23 Reviewed, 4 Pending, 3 Rejected). They use fake `98000xxxxx` numbers and `.example` domains, with repeated indicators so pattern monitoring has something to show. Dates are relative (`days_ago`), so the demo always looks current. |
| `seed/awareness_resources.json` | 3 emergency checklists, 10 articles (~200–240 words each) and 5 official-resource entries |

**Official contact details.** The only phone number and URL presented as official are **1930** and **cybercrime.gov.in**. The RBI consumer-awareness and lender-verification links are deliberately left as visible **TODO placeholders** to be verified before publishing. Bank guidance tells users to use only the number on their card or on the bank's official website.
