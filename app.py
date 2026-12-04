"""Run TrustCheck:  python app.py   (or: flask --app app run)

The database is created and seeded automatically on first run.
"""
import os

from trustcheck import create_app

app = create_app(os.environ.get("TRUSTCHECK_ENV", "development"))

if __name__ == "__main__":
    debug = app.config.get("DEBUG", False) and os.environ.get("TRUSTCHECK_ENV", "development") == "development"
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")), debug=debug)
