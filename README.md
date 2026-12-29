# TrustCheck

**Check before you trust.** Paste a suspicious message, describe a phone call, or enter a payment or loan offer. TrustCheck shows the warning signs, explains each one, and says what to do next.

![A fake KYC message scored as high risk, with reasons and next steps](docs/screenshots/scam-result.png)

## Problem statement

Digital payment fraud in India often works by pressure: a fake KYC deadline, a "digital arrest" call, a relative in trouble, a collect request dressed up as a refund. People need a quick second opinion that explains *why* something looks wrong, in a language they read, without sending their private messages to another company.

## Objectives

- Explain every warning, instead of giving only a score.
- Cover the whole decision: message, link, call, payee, loan, and what to do afterwards.
- Work in English, Hindi and Kannada.
- Store as little as possible, and never store OTPs, PINs or card numbers.

## Key features

- **Scam checker:** scores messages and links against 132 indicators, and shows the matched text, reason and weight. Links are analysed as text and never opened.
- **Call checker:** for fake relatives, "digital arrest" and robocalls. You can type what you heard, tick what happened, or (optional) upload a recording that is turned into text on the server and then deleted.
- **Payment check:** compares who you meant to pay with what the screen shows. It catches look-alike names, changed UPI handles and "pay to receive" tricks.
- **Loan check:** works out the money really received, the true cost and an approximate yearly rate, and points out worrying terms.
- **Three languages:** English, Hindi and Kannada, with the translations checked by a fluent speaker.
- **Community alerts:** reports are cleaned of personal details, previewed, and published only after a moderator approves them.
- **Scam insights:** charts of repeated links, numbers and UPI IDs, found with Pandas.
- **Safety centre:** checklists such as "I shared my OTP", and 10 short articles.

Every risk decision comes from rules, not machine learning, and nothing you enter is sent to another service. The only model is the optional speech-to-text one. Page styles, icons and Chart.js load from public CDNs.

## Technology stack

| Layer | Used |
| --- | --- |
| Backend | Python, Flask, SQLAlchemy, Flask-WTF, Flask-Limiter |
| Database | SQLite |
| Analysis | Python `re` and `difflib`, Pandas |
| Frontend | Jinja templates, Bootstrap 5, Chart.js |
| Speech to text (optional) | faster-whisper, running on the server |
| Testing | pytest |

## System architecture

```mermaid
flowchart LR
    U[Browser] --> B[Blueprints<br/>forms, CSRF, rate limits]
    B --> S[Scam and call analyser]
    B --> P[Payment and loan checks]
    B --> C[Community reports]
    S --> UA[URL analyser]
    T[Transcriber<br/>optional] --> S
    J[(Rule files<br/>JSON)] --> S
    D[(SQLite)] --> S
    C --> R[Sanitizer<br/>removes personal data] --> D
    D --> M[Pattern monitor<br/>Pandas] --> D
```

How a message is scored:

1. **Clean the text**, undoing tricks such as `k.y.c` and `0TP`.
2. **Match the rules**, ignoring safety advice such as "never share your OTP".
3. **Check links** for shorteners, look-alike domains, IP addresses and earlier reports.
4. **Add the weights**, with a limit per category. An OTP request alone gives at least Medium risk.

Full rules, language handling, formulas and privacy details: [docs/how-it-works.md](docs/how-it-works.md).

## Folder structure

```
app.py  config.py  seed.py   start, settings and thresholds, database reset
seed/                        rules, sample messages, demo reports, articles
trustcheck/
  blueprints/                one file per page group, including admin
  services/                  analysers, sanitizer, pattern monitor, transcriber
  translations/              Hindi and Kannada text
  models.py  db.py           tables; seeding and cleanup
  forms.py  i18n.py          input checks; languages
  templates/  static/
tests/                       158 tests
docs/                        how it works, screenshots
```

## Database design

```mermaid
erDiagram
    community_reports }o--o{ scam_patterns : "pattern_reports"
    community_reports { int id PK
        string report_code UK
        string category
        string description_sanitized
        string indicator_masked
        string indicator_hash
        string status }
    scam_patterns { int id PK
        string indicator_hash UK
        string indicator_masked
        int occurrence_count
        string review_status }
    scam_indicators { int id PK
        string pattern
        string pattern_type
        string category
        int risk_weight
        text explanation }
    scan_history { int id PK
        string input_hash
        string redacted_preview
        string risk_level
        int risk_score }
```

- Links, phone numbers and UPI IDs in reports are stored masked, plus a salted hash to find repeats.
- `scan_history` never holds the full message, and rows older than 30 days are deleted when the app starts.
- Smaller tables: `awareness_resources` (articles), `loan_assessments` (saved only if the user agrees), `app_counters` and `users` (reserved; accounts aren't built yet).

## Installation

Requires Python 3.10 or newer.

```bash
git clone https://github.com/adithi-kr/TrustCheck.git
cd TrustCheck
python3 -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

For call recordings, also run `pip install faster-whisper "av<19"`. It downloads a model of about 1.5 GB on first use.

## Local setup

```bash
cp .env.example .env        # then set ADMIN_PASSWORD
```

| Variable | Purpose |
| --- | --- |
| `ADMIN_PASSWORD` | Password for `/admin`. Admin is off when it is empty. |
| `SECRET_KEY`, `HASH_SALT` | Sign cookies and salt the hashes. Required in production. |
| `TRUSTCHECK_ENV` | `development` (default) or `production` |
| `ENABLE_LANGUAGES` | Hindi and Kannada switcher (default on) |

The other settings are explained in [.env.example](.env.example).

## Run the app

```bash
python app.py
```

Open http://127.0.0.1:5000. The database is created and filled with demo data on first run. `python seed.py --reset` deletes everything and starts again.

## Screenshots

| Home | Scam insights |
| --- | --- |
| ![Home page](docs/screenshots/home.png) | ![Charts of reported scams](docs/screenshots/insights.png) |

| Result in Hindi |
| --- |
| ![A Hindi message checked in Hindi](docs/screenshots/hindi-result.png) |

All messages and reports shown are made up.

## Testing

```bash
pytest -q
```

The tests cover each analyser, both languages, privacy cleaning, and full flows such as report, approval and publication. On 60 labelled sample messages, 59 get the expected level, and no genuine one is rated High. Those messages were written for this project, so this is a check for changes, not a real-world accuracy figure. The tests also run on GitHub after every push.

**Known limits**

- New or cleverly worded scams can be missed, and genuine messages can be flagged. Low risk doesn't mean safe.
- To report fraud in India, call **1930** or visit [cybercrime.gov.in](https://cybercrime.gov.in).

## Future enhancements

- User accounts with saved checks (only the table exists now)
- Testing on real, anonymised scam messages
- A browser extension or share button to check messages in place
- An admin page for editing rules

## Author and contributing

Built by **Adithi K R**, Computer Science student at New Horizon College of Engineering, Bangalore. GitHub: [@adithi-kr](https://github.com/adithi-kr)

Bug reports and suggestions are welcome as [issues](https://github.com/adithi-kr/TrustCheck/issues). For a code change, open an issue first, keep the pull request to one topic, and make sure `pytest` passes. To report a security problem, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
