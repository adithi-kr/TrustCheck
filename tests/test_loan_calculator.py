"""Tests for the loan cost calculator."""
from datetime import date, timedelta

import pytest

from trustcheck.services.loan_calculator import LoanInput, assess_loan


def test_acceptance_case(cfg):
    r = assess_loan(LoanInput(amount=5000, processing_fee=1000, total_repayment=6500, duration_value=7), cfg)
    assert r.net_received == 4000
    assert r.total_cost == 2500
    assert r.cost_pct == 62.5
    assert r.annualised_pct > 3000  # 62.5% * 365 / 7 ≈ 3259%
    titles = {c.title for c in r.concerns}
    assert {"Very short loan with a high cost", "Large fees deducted upfront", "Very high annual cost"} <= titles
    text = " ".join([r.summary_level] + [c.title + c.detail for c in r.concerns]).lower()
    assert "fraud" not in text.replace("advance-fee fraud", "")  # never calls the lender fraudulent
    assert any("rbi" in m.lower() for m in r.reminders)


def test_reasonable_loan(cfg):
    r = assess_loan(LoanInput(amount=100000, processing_fee=1000, total_repayment=110000, interest_rate=12,
                              duration_value=12, duration_unit="months"), cfg)
    assert r.annualised_pct < 36
    assert r.summary_level in ("No major concerns found", "A few points to check")


def test_permissions_and_collection(cfg):
    r = assess_loan(LoanInput(amount=5000, total_repayment=5500, duration_value=30, interest_rate=20,
                              permissions=["contacts", "gallery", "camera"], collection_terms=["contacts_informed"],
                              collection_text="We will inform your family and share your photos on WhatsApp group"), cfg)
    titles = {c.title for c in r.concerns}
    assert "App asks for Contacts access" in titles
    assert "Collection terms mention threats or contacting others" in titles


def test_rate_inconsistency(cfg):
    r = assess_loan(LoanInput(amount=10000, total_repayment=13000, interest_rate=12, duration_value=30), cfg)
    assert "Stated rate doesn't match the figures" in {c.title for c in r.concerns}


def test_due_date_used_when_no_duration(cfg):
    today = date(2026, 1, 1)
    r = assess_loan(LoanInput(amount=1000, total_repayment=1100, due_date=today + timedelta(days=10), today=today), cfg)
    assert r.duration_days == 10


def test_advance_fee_flag(cfg):
    r = assess_loan(LoanInput(amount=1000, total_repayment=1100, duration_value=30, advance_fee=True), cfg)
    assert "Fee requested before the loan is paid out" in {c.title for c in r.concerns}


@pytest.mark.parametrize("kw", [dict(amount=0, total_repayment=10), dict(amount=100, processing_fee=100, total_repayment=200)])
def test_invalid_inputs(cfg, kw):
    with pytest.raises(ValueError):
        assess_loan(LoanInput(**kw, duration_value=7), cfg)


def test_summary_is_anonymous(cfg):
    r = assess_loan(LoanInput(amount=5000, processing_fee=1000, total_repayment=6500, duration_value=7), cfg)
    summary = r.to_summary()
    assert set(summary) >= {"net_received", "annualised_pct", "concerns"}
    assert all(isinstance(c, str) for c in summary["concerns"])
