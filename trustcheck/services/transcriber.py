"""Optional, on-device speech-to-text for call recordings.

Uses `faster-whisper` (a local Whisper model) when it is installed – audio
never leaves the server and is deleted straight after transcription. If the
package is missing, ``is_available()`` returns False and the call checker
simply asks the user to type what they heard.

Whisper's ``translate`` task is used so that Hindi and other Indian-language
calls come out as English text, which the rules understand.
"""
from __future__ import annotations

import importlib.util
import logging
import os
import tempfile
import threading
from functools import lru_cache

log = logging.getLogger(__name__)
_lock = threading.Lock()


class TranscriptionError(Exception):
    """User-facing problem with an uploaded recording.

    ``template`` is an English message with ``%(name)s`` placeholders so the
    caller can translate it; ``str(exc)`` gives the filled-in English text.
    """

    def __init__(self, template: str, **params):
        self.template, self.params = template, params
        super().__init__(template % params if params else template)


def is_available() -> bool:
    return importlib.util.find_spec("faster_whisper") is not None


def allowed_extension(filename: str, allowed: list[str]) -> bool:
    ext = os.path.splitext(filename or "")[1].lower().lstrip(".")
    return bool(ext) and ext in allowed


@lru_cache(maxsize=2)
def _model(size: str):
    from faster_whisper import WhisperModel  # imported lazily: heavy, optional

    log.info("Loading Whisper model '%s' (first use may download it)", size)
    return WhisperModel(size, device="auto", compute_type="int8")


def transcribe(stream, filename: str, config: dict) -> str:
    """Transcribe an uploaded audio stream. The temporary file is always removed."""
    if not is_available():
        raise TranscriptionError("Audio transcription isn't set up on this server. Please type what you heard instead.")
    if not allowed_extension(filename, config["CALL_AUDIO_EXTENSIONS"]):
        raise TranscriptionError("Please upload an audio file (%(types)s).", types=", ".join(config["CALL_AUDIO_EXTENSIONS"]))

    suffix = os.path.splitext(filename)[1].lower()
    fd, path = tempfile.mkstemp(prefix="tc-call-", suffix=suffix)
    try:
        with os.fdopen(fd, "wb") as fh:
            stream.save(fh) if hasattr(stream, "save") else fh.write(stream.read())
        try:
            # One transcription at a time keeps memory use predictable.
            with _lock:
                segments, info = _model(config["CALL_WHISPER_MODEL"]).transcribe(
                    path, task="translate", vad_filter=True, beam_size=1)
                max_seconds = config["CALL_AUDIO_MAX_SECONDS"]
                if info.duration and info.duration > max_seconds:
                    raise TranscriptionError(
                        "That recording is longer than %(minutes)s minutes. "
                        "Please trim it to the suspicious part, or type what you heard.", minutes=max_seconds // 60)
                text = " ".join(seg.text.strip() for seg in segments).strip()
        except TranscriptionError:
            raise
        except Exception as exc:  # decoding errors, corrupt files, model issues
            log.warning("Transcription failed: %s", exc.__class__.__name__)
            raise TranscriptionError("We couldn't read that recording. Try another format, or type what you heard.") from None
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    if not text:
        raise TranscriptionError("We couldn't hear any speech in that recording. Please type what you heard instead.")
    return text[: config["MAX_MESSAGE_LENGTH"]]
