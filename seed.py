"""Load (or re-load) all seed files into the database.

Usage:
    python seed.py           # seed only if the database is empty
    python seed.py --reset   # DROP all tables and re-seed (destroys data!)
"""
import argparse
import os

from trustcheck import create_app
from trustcheck.db import seed_database
from trustcheck.models import AwarenessResource, CommunityReport, ScamIndicator, ScamPattern


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reset", action="store_true", help="drop all tables and re-seed")
    args = parser.parse_args()

    os.environ.setdefault("TRUSTCHECK_ENV", "development")
    app = create_app()
    with app.app_context():
        # create_app() already seeds an empty database automatically.
        if args.reset:
            counts = seed_database(app, reset=True)
            print("Re-seeded:", ", ".join(f"{k}={v}" for k, v in counts.items()))
            return
        print(f"Database ready: indicators={ScamIndicator.query.count()}, "
              f"resources={AwarenessResource.query.count()}, reports={CommunityReport.query.count()}, "
              f"patterns={ScamPattern.query.count()}. Use --reset to drop and re-seed.")


if __name__ == "__main__":
    main()
