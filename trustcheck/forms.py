"""WTForms definitions – server-side validation for every user input."""
from __future__ import annotations

from flask import current_app
from flask_wtf import FlaskForm
from flask_wtf.file import FileField
from wtforms import (BooleanField, DateField, DecimalField, HiddenField, IntegerField, PasswordField,
                     SelectField, SelectMultipleField, StringField, SubmitField, TextAreaField)
from wtforms.validators import DataRequired, InputRequired, Length, NumberRange, Optional, ValidationError
from wtforms.widgets import CheckboxInput, ListWidget

from .i18n import gettext as _
from .models import PATTERN_STATUSES, REPORT_CATEGORIES, SOURCE_CHANNELS
from .services.call_analyzer import CALL_CONTEXT
from .services.loan_calculator import COLLECTION_TERMS, PERMISSIONS


class TCForm(FlaskForm):
    """FlaskForm that shows labels, choices and errors in the user's language."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for f in self:
            if f.label is not None and f.label.text:
                f.label.text = _(f.label.text)
            if getattr(f, "choices", None) and isinstance(f.choices, list):
                f.choices = [(c[0], _(c[1])) + tuple(c[2:]) for c in f.choices]

    def validate(self, extra_validators=None):
        ok = super().validate(extra_validators)
        self.localize_errors()
        return ok

    def localize_errors(self) -> None:
        for f in self:
            if isinstance(f.errors, list):
                f.errors[:] = [_(e) if isinstance(e, str) else e for e in f.errors]


class MultiCheckboxField(SelectMultipleField):
    widget = ListWidget(prefix_label=False)
    option_widget = CheckboxInput()


def _max_len(key: str):
    def check(_form, field):
        limit = current_app.config[key]
        if field.data and len(field.data) > limit:
            raise ValidationError(_("Please keep this under %(n)s characters.", n=limit))
    return check


# --------------------------------------------------------------- checker
class CheckForm(TCForm):
    message = TextAreaField("Message", validators=[Optional(), _max_len("MAX_MESSAGE_LENGTH")])
    url = StringField("Link (optional)", validators=[Optional(), _max_len("MAX_URL_LENGTH")])
    submit = SubmitField("Analyse Now")

    def validate(self, extra_validators=None):
        ok = super().validate(extra_validators)
        if ok and not (self.message.data or "").strip() and not (self.url.data or "").strip():
            self.message.errors.append(_("Paste a message or a link to check."))
            return False
        return ok


# ------------------------------------------------------------ call check
class CallCheckForm(TCForm):
    transcript = TextAreaField("What did the caller say?", validators=[Optional(), _max_len("MAX_MESSAGE_LENGTH")])
    recording = FileField("Call recording (optional)")
    context = MultiCheckboxField("What happened on the call?", choices=[(k, v[0]) for k, v in CALL_CONTEXT.items()],
                                 validators=[Optional()])
    submit = SubmitField("Check this call")

    def has_recording(self) -> bool:
        f = self.recording.data
        return bool(f and getattr(f, "filename", ""))

    def validate(self, extra_validators=None):
        ok = super().validate(extra_validators)
        if ok and not (self.transcript.data or "").strip() and not self.has_recording() and not self.context.data:
            self.transcript.errors.append(_("Type what the caller said, upload a recording, or tick what happened on the call."))
            return False
        return ok


# --------------------------------------------------------------- payment
class PaymentForm(TCForm):
    expected_name = StringField("Who do you intend to pay?", validators=[DataRequired(), Length(max=120)])
    expected_id = StringField("Their phone number or UPI ID (optional)", validators=[Optional(), Length(max=120)])
    details_source = SelectField("Where did you get these details?", default="contacts", choices=[
        ("contacts", "Saved in my contacts / I already knew them"),
        ("phone_lookup", "Looked up their number in my UPI app"),
        ("in_person", "They told me in person"),
        ("same_channel", "Copied from the message / link / QR I'm checking"),
        ("unknown", "I only know their name"),
    ])
    expected_amount = DecimalField("Amount you expect (₹, optional)", places=2,
                                   validators=[Optional(), NumberRange(min=0, max=10_000_000)])
    shown_name = StringField("Name shown on the payment screen", validators=[DataRequired(), Length(max=120)])
    shown_id = StringField("UPI ID / phone / account shown", validators=[Optional(), Length(max=120)])
    shown_amount = DecimalField("Amount on the request (₹)", places=2,
                                validators=[Optional(), NumberRange(min=0, max=10_000_000)])
    source = SelectField("Where did the request come from?", choices=[
        ("qr", "QR code"), ("collect", "UPI collect request"), ("message", "Message (SMS/WhatsApp/email)"),
        ("call", "Phone call"), ("other", "Other / I'm initiating it"),
    ])
    intent = SelectField("Are you paying or receiving money?", choices=[
        ("pay", "I'm paying someone"), ("receive", "I expect to RECEIVE money")])
    purpose = SelectField("What is this payment for?", choices=[
        ("personal", "Personal (friend, family, individual seller)"),
        ("business", "Business / shop / company"),
        ("official", "Official (bank, government, utility, fine, tax)"),
    ])
    pressured = BooleanField("I'm being pressured to pay quickly")
    submit = SubmitField("Check payment")


# ------------------------------------------------------------------ loan
class LoanForm(TCForm):
    amount = DecimalField("Loan amount offered / sanctioned (₹)", places=2,
                          validators=[InputRequired(), NumberRange(min=1, max=100_000_000)])
    processing_fee = DecimalField("Processing fee (₹)", places=2, default=0,
                                  validators=[Optional(), NumberRange(min=0, max=100_000_000)])
    other_charges = DecimalField("Other charges, GST, insurance (₹)", places=2, default=0,
                                 validators=[Optional(), NumberRange(min=0, max=100_000_000)])
    total_repayment = DecimalField("Total amount to repay (₹)", places=2,
                                   validators=[InputRequired(), NumberRange(min=1, max=1_000_000_000)])
    interest_rate = DecimalField("Interest rate stated (% per year, optional)", places=2,
                                 validators=[Optional(), NumberRange(min=0, max=10_000)])
    frequency = SelectField("Repayment frequency", choices=[
        ("one_time", "One-time"), ("daily", "Daily"), ("weekly", "Weekly"), ("monthly", "Monthly")])
    duration_value = IntegerField("Duration", validators=[Optional(), NumberRange(min=1, max=3650)])
    duration_unit = SelectField("Unit", choices=[("days", "days"), ("weeks", "weeks"), ("months", "months")])
    due_date = DateField("Due date (optional)", validators=[Optional()])
    permissions = MultiCheckboxField("Permissions the app asked for",
                                     choices=[(k, v[0]) for k, v in PERMISSIONS.items()])
    collection_terms = MultiCheckboxField("Collection terms",
                                          choices=[(k, v[0]) for k, v in COLLECTION_TERMS.items()])
    collection_text = TextAreaField("Anything else in the terms or messages from the lender? (optional)",
                                    validators=[Optional(), Length(max=1000)])
    advance_fee = BooleanField("I was asked to pay a fee BEFORE receiving the loan")
    save_summary = BooleanField("Save an anonymous summary (no names or contact details) to help improve TrustCheck")
    submit = SubmitField("Calculate true cost")

    def validate(self, extra_validators=None):
        ok = super().validate(extra_validators)
        if ok and not self.duration_value.data and not self.due_date.data:
            self.duration_value.errors.append(_("Enter the loan duration or a due date."))
            return False
        return ok


# ------------------------------------------------------------ community
class ReportForm(TCForm):
    category = SelectField("Category", choices=[(c, c) for c in REPORT_CATEGORIES], validators=[DataRequired()])
    description = TextAreaField("What happened?", validators=[DataRequired(), Length(min=15, max=1000, message="Please write between 15 and 1000 characters.")])
    suspicious_url = StringField("Suspicious link (optional)", validators=[Optional(), Length(max=300)])
    suspicious_contact = StringField("Suspicious phone / UPI ID / email (optional)", validators=[Optional(), Length(max=120)])
    incident_date = DateField("Date of incident", validators=[DataRequired()])
    source_channel = SelectField("How did it reach you?", choices=[(c, c) for c in SOURCE_CHANNELS])
    action = HiddenField(default="preview")
    submit = SubmitField("Preview report")


class ReportFilterForm(TCForm):
    class Meta:
        csrf = False  # GET search form

    q = StringField("Keyword", validators=[Optional(), Length(max=100)])
    category = SelectField("Category", choices=[("", "All categories")] + [(c, c) for c in REPORT_CATEGORIES],
                           validators=[Optional()])
    indicator_type = SelectField("Indicator", choices=[
        ("", "Any indicator"), ("url", "Link / URL"), ("phone", "Phone number"), ("upi", "UPI ID"),
        ("email", "Email"), ("other", "Other"), ("none", "No indicator")], validators=[Optional()])
    date_from = DateField("From", validators=[Optional()])
    date_to = DateField("To", validators=[Optional()])


# ---------------------------------------------------------------- admin
class AdminLoginForm(TCForm):
    password = PasswordField("Admin password", validators=[DataRequired(), Length(max=200)])
    submit = SubmitField("Sign in")


class RejectForm(TCForm):
    reason = StringField("Reason for rejection", validators=[DataRequired(), Length(max=300)])
    submit = SubmitField("Reject")


class EditReportForm(TCForm):
    category = SelectField("Category", choices=[(c, c) for c in REPORT_CATEGORIES])
    description = TextAreaField("Description (sanitised)", validators=[DataRequired(), Length(max=1000)])
    indicator_masked = StringField("Displayed indicator (masked)", validators=[Optional(), Length(max=300)])
    submit = SubmitField("Save changes")


class PatternStatusForm(TCForm):
    status = SelectField("Status", choices=[(s, s) for s in PATTERN_STATUSES])
    submit = SubmitField("Update")


class SimpleActionForm(TCForm):
    """CSRF-protected button-only form (approve, refresh, logout)."""
    submit = SubmitField("Go")
