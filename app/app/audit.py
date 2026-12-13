from flask import current_app, request

from .db import get_db
from .metrics import record_audit_event


def log_event(action, user_id=None):
    db = get_db()
    db.execute(
        "INSERT INTO audit_log (user_id, action, ip) VALUES (?, ?, ?)",
        (user_id, action, request.remote_addr),
    )
    db.commit()

    # Same event, now machine-readable and correlated with the request id.
    # WARNING: never add passwords, tokens or document contents here.
    record_audit_event(action)
    current_app.logger.info(
        "security_event",
        extra={
            "event": action,
            "user_id": user_id,
            "remote_addr": request.remote_addr,
        },
    )
