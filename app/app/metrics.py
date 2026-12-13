"""Prometheus metrics for requests, security events and database failures.

Only server-defined label values are used (method, Flask route template, status),
never usernames, raw paths or other user-controlled data. Under gunicorn the
PROMETHEUS_MULTIPROC_DIR environment variable enables prometheus_client's
multiprocess mode, so counters from both workers are aggregated on scrape.
"""
import os

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Histogram,
    generate_latest,
    multiprocess,
)

HTTP_REQUESTS = Counter(
    "docvault_http_requests_total",
    "HTTP requests handled by the app.",
    ["method", "route", "status"],
)
REQUEST_DURATION = Histogram(
    "docvault_request_duration_seconds",
    "HTTP request duration in seconds.",
    ["method", "route"],
)
LOGIN_FAILURES = Counter(
    "docvault_login_failures_total",
    "Failed login attempts, including attempts against unknown usernames.",
)
LOCKOUTS = Counter(
    "docvault_lockouts_total",
    "Accounts temporarily locked after repeated failed logins.",
)
IDOR_PROBES = Counter(
    "docvault_idor_probes_total",
    "Requests for a document that exists but is not accessible to the caller.",
)
ADMIN_DENIED = Counter(
    "docvault_admin_denied_total",
    "Authenticated non-admin users rejected by an admin-only endpoint.",
)
DB_ERRORS = Counter(
    "docvault_db_errors_total",
    "Database operations that raised an exception.",
)


def observe_request(method, route, status, duration_seconds):
    HTTP_REQUESTS.labels(method=method, route=route, status=str(status)).inc()
    REQUEST_DURATION.labels(method=method, route=route).observe(duration_seconds)


def record_audit_event(action):
    if action == "login_failed":
        LOGIN_FAILURES.inc()
    elif action == "account_locked_bruteforce":
        LOCKOUTS.inc()
    elif action.startswith("idor_attempt:"):
        IDOR_PROBES.inc()
    elif action == "admin_access_denied":
        ADMIN_DENIED.inc()


def record_db_error():
    DB_ERRORS.inc()


def metrics_payload():
    """Return (bytes, content_type), aggregating all workers in multiprocess mode."""
    if os.environ.get("PROMETHEUS_MULTIPROC_DIR"):
        registry = CollectorRegistry()
        multiprocess.MultiProcessCollector(registry)
        return generate_latest(registry), CONTENT_TYPE_LATEST
    return generate_latest(), CONTENT_TYPE_LATEST
