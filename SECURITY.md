# Security

## Reporting a problem

Please don't put the details of a security problem in a public issue. Open an [issue](https://github.com/adithi-kr/TrustCheck/issues) that only says you found one, and I will reply with a private way to send the details.

Useful details: what someone could do with it, the steps to repeat it, and the commit you tested.

Only the latest version on `main` gets fixes. This is a student project, so replies may take a few days.

## What the project does

- Every form needs a CSRF token, and message checks are rate limited.
- Messages are never stored in full.
- In production the app won't start without `SECRET_KEY`, `HASH_SALT` and `ADMIN_PASSWORD`.
