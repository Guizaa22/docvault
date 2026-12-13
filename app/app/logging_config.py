"""Structured JSON logging for the app and for security audit events.

Every log line carries the request id, but never request bodies, passwords,
tokens, Authorization headers, document contents or query strings.
"""
import json
import logging
import sys
from datetime import datetime, timezone

from .request_context import request_id_var

# Extra record attributes that are safe to serialize when present.
_EXTRA_FIELDS = (
    "event",
    "method",
    "path",
    "status",
    "duration_ms",
    "user_id",
    "remote_addr",
)


class RequestIdFilter(logging.Filter):
    def filter(self, record):
        if not getattr(record, "request_id", None):
            record.request_id = request_id_var.get()
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record):
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
            "request_id": getattr(record, "request_id", request_id_var.get()),
        }
        for field in _EXTRA_FIELDS:
            if hasattr(record, field):
                payload[field] = getattr(record, field)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=True, separators=(",", ":"))


def configure_logging(app):
    """Send the application logger's records to stdout as one JSON object per line.

    Gunicorn is configured separately (docker/gunicorn.conf.py) so access logs are
    JSON too; gunicorn's own startup/error lines stay on stderr.
    """
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(RequestIdFilter())

    app.logger.handlers.clear()
    app.logger.addHandler(handler)
    app.logger.setLevel(logging.INFO)
    # Avoid duplicating every line through the root logger configured by gunicorn.
    app.logger.propagate = False
