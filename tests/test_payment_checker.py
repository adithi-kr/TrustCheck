"""Tests for the payment recipient check."""
from trustcheck.services.payment_checker import (MATCH, MISMATCH, PARTIAL, PaymentInput, check_payment,
                                                 is_lookalike, name_similarity)


def run(cfg, **kw):
    base = dict(expected_name="Rohit Sharma", shown_name="Rohit Sharma")
    base.update(kw)
    return check_payment(PaymentInput(**base), cfg)


def titles(result):
    return {f.title for f in result.findings}


def test_acceptance_lookalike_name_and_upi(cfg):
    r = run(cfg, shown_name="Rohlt Sharrna", expected_id="rohit.sharma@okaxis", shown_id="rohit.sharma@okaxls")
    assert r.verdict == MISMATCH and r.risk_level == "High"
    assert "Look-alike name" in titles(r)
    assert titles(r) & {"Look-alike UPI ID", "UPI ID does not match", "Different UPI handle"}
    assert r.next_steps[0].startswith("Do not pay")


def test_exact_match_low(cfg):
    r = run(cfg, expected_id="rohit.sharma@okaxis", shown_id="rohit.sharma@okaxis", source="other")
    assert r.verdict == MATCH and r.risk_level == "Low"


def test_case_titles_initials_and_order(cfg):
    assert name_similarity("Rohit Sharma", "MR. ROHIT SHARMA") == 1.0
    assert name_similarity("Rohit Sharma", "Sharma Rohit") == 1.0
    assert name_similarity("Rohit Kumar Sharma", "R K Sharma") >= 0.9


def test_partial_match(cfg):
    r = run(cfg, shown_name="Rohit Verma", source="other")
    assert r.verdict in (PARTIAL, MISMATCH)


def test_mismatch(cfg):
    r = run(cfg, shown_name="Ankit Traders")
    assert r.verdict == MISMATCH and r.risk_level == "High"


def test_different_handle(cfg):
    r = run(cfg, expected_id="rohit@okaxis", shown_id="rohit@ybl", source="other")
    assert "Different UPI handle" in titles(r)


def test_lookalike_helper():
    assert is_lookalike("paytm", "paytrn")
    assert not is_lookalike("Rohit", "Rohit")


def test_collect_request_when_receiving(cfg):
    r = run(cfg, intent="receive", source="collect")
    assert "You are being asked to PAY, not receive" in titles(r)
    assert r.risk_level == "High"


def test_personal_id_for_official_payment(cfg):
    r = run(cfg, expected_name="State Electricity Board", shown_name="State Electricity Board",
            shown_id="9800000210@ybl", purpose="official")
    assert "Personal ID for an official payment" in titles(r)


def test_amount_and_pressure(cfg):
    r = run(cfg, expected_amount=500.0, shown_amount=5000.0, source="call", pressured=True)
    assert {"Amount is different", "You are being rushed"} <= titles(r)


def test_phone_vs_upi_phone(cfg):
    r = run(cfg, expected_id="9800000210", shown_id="9800000210@ybl", source="other")
    assert "Payment ID does not match" not in titles(r)


def test_details_copied_from_requester_is_not_a_match(cfg):
    r = run(cfg, expected_id="rohit@okaxis", shown_id="rohit@okaxis", source="message", details_source="same_channel")
    assert "Details came from the requester" in titles(r)
    assert r.verdict == PARTIAL and r.risk_level == "High"
    assert any("Pay phone number" in s for s in r.next_steps)


def test_name_only_suggests_phone_lookup(cfg):
    r = run(cfg, source="other", details_source="unknown")
    assert "No trusted ID to compare" in titles(r)
    assert r.verdict == MATCH and r.risk_level == "Low"
    assert any("Pay phone number" in s for s in r.next_steps)


def test_phone_vs_name_style_upi_is_not_a_mismatch(cfg):
    r = run(cfg, expected_id="9876543210", shown_id="rohit.sharma@okaxis", source="other", details_source="contacts")
    assert "Payment ID does not match" not in titles(r)
    assert "Phone and UPI ID can't be compared" in titles(r)
    assert r.verdict == MATCH and r.risk_level == "Low"


def test_phone_vs_phone_based_upi_still_compared(cfg):
    ok = run(cfg, expected_id="9876543210", shown_id="9876543210@ybl", source="other")
    bad = run(cfg, expected_id="9876543210", shown_id="9123456780@ybl", source="other")
    assert ok.verdict == MATCH
    assert bad.verdict == MISMATCH and "Payment ID does not match" in titles(bad)
