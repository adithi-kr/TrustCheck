"""Integration tests through the Flask test client."""
from datetime import date

from trustcheck.db import db
from trustcheck.models import CommunityReport, ScanHistory


def test_pages_render(client):
    for path in ["/", "/check/", "/payment/", "/loan/", "/community/", "/community/report", "/insights/",
                 "/safety/", "/safety/shared-otp-or-pin", "/safety/upi-collect-request-scam", "/admin/login"]:
        r = client.get(path)
        assert r.status_code == 200, path
        assert b"TrustCheck gives guidance, not legal or financial advice" in r.data


def test_health_and_404(client):
    assert client.get("/health").get_json()["status"] == "ok"
    r = client.get("/does-not-exist")
    assert r.status_code == 404 and b"Page not found" in r.data


def test_security_headers(client):
    r = client.get("/")
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"


def test_check_flow_stores_only_hash_and_preview(app, client):
    msg = "Dear customer, your KYC has expired. Share OTP 482913 now: http://sbi-kyc-update.xyz"
    r = client.post("/check/", data={"message": msg})
    assert r.status_code == 200
    assert b"High risk" in r.data and b"Why this was flagged" in r.data
    assert b"hxxp://sbi-kyc-update[.]xyz" in r.data
    with app.app_context():
        row = ScanHistory.query.order_by(ScanHistory.id.desc()).first()
        assert row.risk_level == "High"
        assert "482913" not in (row.redacted_preview or "")
        assert msg not in row.triggered_signals_json and len(row.input_hash) == 64


def test_check_requires_input(client):
    r = client.post("/check/", data={"message": "", "url": ""})
    assert r.status_code == 400 and b"Paste a message or a link" in r.data


def test_reported_url_is_matched(client):
    # Seeded reviewed reports contain sbi-kyc-update.example
    r = client.post("/check/", data={"url": "http://sbi-kyc-update.example/anything"})
    assert b"This URL has been reported" in r.data


def test_payment_flow(client):
    r = client.post("/payment/", data={"expected_name": "Rohit Sharma", "shown_name": "Rohlt Sharrna",
                                       "expected_id": "rohit.sharma@okaxis", "shown_id": "rohit.sharma@okaxls",
                                       "source": "qr", "intent": "pay", "purpose": "personal"})
    assert r.status_code == 200 and b"Mismatch" in r.data and b"Look-alike name" in r.data


def test_payment_flags_details_copied_from_requester(client):
    r = client.post("/payment/", data={"expected_name": "Rohit Sharma", "shown_name": "Rohit Sharma",
                                       "expected_id": "rohit@okaxis", "shown_id": "rohit@okaxis",
                                       "details_source": "same_channel", "source": "message",
                                       "intent": "pay", "purpose": "personal"})
    assert r.status_code == 200 and b"Details came from the requester" in r.data
    assert b"Pay phone number" in r.data


def test_loan_flow(client):
    r = client.post("/loan/", data={"amount": "5000", "processing_fee": "1000", "other_charges": "0",
                                    "total_repayment": "6500", "duration_value": "7", "duration_unit": "days",
                                    "frequency": "one_time"})
    assert r.status_code == 200
    assert "₹4,000".encode() in r.data and "₹2,500".encode() in r.data
    assert b"fraudulent lender" not in r.data.lower()


def _report_data(**kw):
    data = {"category": "Phishing", "source_channel": "SMS", "incident_date": date.today().isoformat(),
            "description": "Got SMS asking OTP 554433 to update KYC. Caller said my name is Ravi Kumar. Card 4111 1111 1111 1111",
            "suspicious_url": "http://kyc-test.example/login", "suspicious_contact": "9800001234"}
    data.update(kw)
    return data


def test_report_preview_redacts_and_confirm_is_pending(app, client):
    r = client.post("/community/report", data=_report_data(action="preview"))
    assert r.status_code == 200
    assert b"554433" not in r.data and b"4111 1111" not in r.data and b"Ravi Kumar" not in r.data
    assert b"98XXXX" in r.data
    r = client.post("/community/report", data=_report_data(action="confirm"))
    assert r.status_code == 302 and "/community/submitted/R" in r.headers["Location"]
    with app.app_context():
        rep = CommunityReport.query.order_by(CommunityReport.id.desc()).first()
        assert rep.status == "Pending Review" and rep.report_code == "R031"
        assert "554433" not in rep.description_sanitized and rep.indicator_masked == "98XXXXX234"
    listing = client.get("/community/?q=kyc-test")
    assert b"R031" not in listing.data  # pending is never public


def test_future_incident_date_rejected(client):
    r = client.post("/community/report", data=_report_data(action="preview", incident_date="2999-01-01"))
    assert r.status_code == 400


def test_public_list_only_reviewed(app, client):
    r = client.get("/community/")
    with app.app_context():
        for rep in CommunityReport.query.filter(CommunityReport.status != "Reviewed").all():
            assert rep.report_code.encode() not in r.data
    assert b"A report does not prove wrongdoing" in r.data


def test_filters(client):
    r = client.get("/community/?category=Fake+job")
    assert b"Fake job" in r.data and b"Lottery/prize" not in r.data.split(b"<form")[-1].split(b"</form>")[-1]


def test_admin_requires_login_and_approve_flow(app, client):
    assert client.get("/admin/").status_code == 302
    assert b"Incorrect password" in client.post("/admin/login", data={"password": "wrong"}).data
    r = client.post("/admin/login", data={"password": "test-admin-password"})
    assert r.status_code == 302
    with app.app_context():
        pending = CommunityReport.query.filter_by(status="Pending Review").first()
        pid, code = pending.id, pending.report_code
    assert client.get("/admin/").status_code == 200
    client.post(f"/admin/report/{pid}/approve")
    with app.app_context():
        assert db.session.get(CommunityReport, pid).status == "Reviewed"
    assert code.encode() in client.get(f"/community/?q={code}").data


def test_admin_reject_and_edit_resanitises(app, client):
    client.post("/admin/login", data={"password": "test-admin-password"})
    with app.app_context():
        pid = CommunityReport.query.filter_by(status="Pending Review").first().id
    client.post(f"/admin/report/{pid}/edit", data={"category": "Other", "description": "OTP is 123456 test edit",
                                                   "indicator_masked": ""})
    client.post(f"/admin/report/{pid}/reject", data={"reason": "Duplicate"})
    with app.app_context():
        rep = db.session.get(CommunityReport, pid)
        assert rep.status == "Rejected" and rep.reject_reason == "Duplicate"
        assert "123456" not in rep.description_sanitized


def test_insights_has_data(client):
    r = client.get("/insights/")
    assert r.status_code == 200 and b'id="insights-data"' in r.data and b"Recurring indicators" in r.data


def test_csrf_enforced_when_enabled():
    from trustcheck import create_app
    import config
    config.TestingConfig.WTF_CSRF_ENABLED = True
    try:
        app = create_app("testing")
        r = app.test_client().post("/check/", data={"message": "hi"})
        assert r.status_code == 400 and b"session expired" in r.data
    finally:
        config.TestingConfig.WTF_CSRF_ENABLED = False
