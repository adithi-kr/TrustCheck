"""Shared pytest fixtures."""
import json
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

from config import TestingConfig  # noqa: E402
from trustcheck.services.scam_analyzer import ScamAnalyzer  # noqa: E402

SEED_DIR = os.path.join(ROOT, "seed")


@pytest.fixture(scope="session")
def cfg() -> dict:
    return {k: getattr(TestingConfig, k) for k in dir(TestingConfig) if k.isupper()}


@pytest.fixture(scope="session")
def indicators() -> list[dict]:
    with open(os.path.join(SEED_DIR, "scam_indicators.json"), encoding="utf-8") as fh:
        return json.load(fh)


@pytest.fixture(scope="session")
def analyzer(indicators, cfg) -> ScamAnalyzer:
    return ScamAnalyzer(indicators, cfg)


@pytest.fixture()
def app():
    from trustcheck import create_app
    application = create_app("testing")
    yield application


@pytest.fixture()
def client(app):
    return app.test_client()
