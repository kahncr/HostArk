"""Secret-redacting logging utilities for console and live UI log output."""

from __future__ import annotations

import logging
import re
import threading
from datetime import datetime
from typing import Callable

_SECRET_REGISTRY_LOCK = threading.Lock()
_REGISTERED_SECRETS: set[str] = set()

_HEADER_TOKEN_RE = re.compile(r"(Authorization\s*:\s*(?:whm|cpanel|basic|bearer)\s+)([^\s'\",]+)", re.IGNORECASE)
_QUERY_SECRET_RE = re.compile(
    r"((?:token|api_token|session|security_token|password|passwd|pass|secret|accesshash|cpsession)=)([^&\s'\",;#)]+)",
    re.IGNORECASE,
)
_CPSESS_RE = re.compile(r"\bcpsess[0-9]{6,}\b", re.IGNORECASE)


def register_secret_for_redaction(secret: str | None) -> None:
    """Register a runtime secret so it is automatically masked in all log messages."""
    if not secret:
        return
    cleaned = secret.strip()
    if len(cleaned) >= 4:
        with _SECRET_REGISTRY_LOCK:
            _REGISTERED_SECRETS.add(cleaned)


def redact_secrets(message: str) -> str:
    """Scrub registered secrets, auth headers, query secrets, and cPanel session tokens."""
    if not message:
        return ""
    sanitized = message
    with _SECRET_REGISTRY_LOCK:
        secrets = sorted(_REGISTERED_SECRETS, key=len, reverse=True)
    for sec in secrets:
        if sec in sanitized:
            sanitized = sanitized.replace(sec, "***REDACTED***")
    sanitized = _HEADER_TOKEN_RE.sub(r"\1***REDACTED***", sanitized)
    sanitized = _QUERY_SECRET_RE.sub(r"\1***REDACTED***", sanitized)
    sanitized = _CPSESS_RE.sub("cpsess***REDACTED***", sanitized)
    return sanitized


def _redact_record_exception(record: logging.LogRecord) -> None:
    if record.exc_info:
        try:
            formatted = logging.Formatter().formatException(record.exc_info)
            record.exc_text = redact_secrets(formatted)
        except Exception:
            record.exc_text = redact_secrets(str(record.exc_info))
        record.exc_info = None
    elif record.exc_text:
        record.exc_text = redact_secrets(record.exc_text)


class SecretRedactingFilter(logging.Filter):
    """Logging filter that guarantees secrets never reach log handlers."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            record.msg = redact_secrets(rendered)
            record.args = ()
        except Exception:
            record.msg = redact_secrets(str(record.msg))
            record.args = ()
        _redact_record_exception(record)
        return True


class CallbackLogHandler(logging.Handler):
    """Thread-safe log handler forwarding redacted entries to a UI callback."""

    def __init__(self, callback: Callable[[str, str, str], None]) -> None:
        super().__init__()
        self._callback = callback
        self.addFilter(SecretRedactingFilter())

    def emit(self, record: logging.LogRecord) -> None:
        try:
            _redact_record_exception(record)
            ts = datetime.fromtimestamp(record.created).strftime("%H:%M:%S")
            level = record.levelname
            message = redact_secrets(record.getMessage())
            self._callback(ts, level, message)
        except Exception:
            pass


def configure_logging(level: int = logging.INFO) -> logging.Logger:
    """Configure application root logger with secret redaction."""
    logger = logging.getLogger("whm_backup")
    logger.setLevel(level)
    logger.propagate = False
    if not any(isinstance(h, logging.StreamHandler) for h in logger.handlers):
        handler = logging.StreamHandler()
        handler.setLevel(level)
        handler.addFilter(SecretRedactingFilter())
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s", "%Y-%m-%d %H:%M:%S")
        )
        logger.addHandler(handler)
    return logger
