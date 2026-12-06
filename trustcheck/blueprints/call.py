"""Module 01b – Scam Call Checker (fake relative emergencies, digital arrest, …)."""
from flask import Blueprint, current_app, render_template

from ..extensions import limiter
from ..forms import CallCheckForm, CheckForm
from ..i18n import gettext as _
from ..models import ScamIndicator
from ..services import sanitizer, transcriber
from ..services.call_analyzer import analyze_call
from ..services.runtime import config_dict, get_call_indicators, record_scan, reported_url_count

bp = Blueprint("call", __name__, url_prefix="/call")


def _render_form(form, status=200, audio_error=None):
    return render_template("call/index.html", form=form, audio_enabled=transcriber.is_available(),
                           audio_error=audio_error), status


@bp.get("/")
def index():
    return _render_form(CallCheckForm())


@bp.post("/")
@limiter.limit(lambda: current_app.config["RATELIMIT_CHECK"])
def analyse():
    form = CallCheckForm()
    if not form.validate_on_submit():
        return _render_form(form, 400)

    typed = (form.transcript.data or "").strip()
    transcript, from_audio, audio_error = typed, False, None
    if form.has_recording():
        try:
            heard = transcriber.transcribe(form.recording.data, form.recording.data.filename, config_dict())
        except transcriber.TranscriptionError as exc:
            if not typed and not form.context.data:
                return _render_form(form, 400, audio_error=_(exc.template, **exc.params))
            audio_error = _(exc.template, **exc.params)  # still check what was typed / ticked
        else:
            transcript = f"{heard}\n{typed}".strip()[: current_app.config["MAX_MESSAGE_LENGTH"]]
            from_audio = True

    indicators = [i.to_dict() for i in ScamIndicator.query.filter_by(active=True).all()]
    result = analyze_call(transcript, form.context.data or [], indicators, get_call_indicators(),
                          config_dict(), reported_lookup=reported_url_count)
    record_scan(transcript, "", result, input_type="call")

    report_prefill = {
        "description": sanitizer.sanitize_description(
            transcript or "Suspicious phone call.", current_app.config["MAX_REPORT_DESCRIPTION"]).text,
        "suspicious_url": "",
        "source_channel": "Call",
        "category": "Impersonation",
    }
    return render_template("call/result.html", result=result, message=transcript, from_audio=from_audio,
                           audio_error=audio_error, prefill=report_prefill, form=CheckForm())
